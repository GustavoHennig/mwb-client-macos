using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using MouseWithoutBorders.Core;

namespace ProtocolExtractor
{
    // Golden files for the PowerToys >= 0.103 wire protocol (PR #52944).
    //
    // magic.bin          Encryption.Get24BitHash: 4 bytes (uint, little endian).
    // handshake.bin      The identification frame both sides send right after the
    //                    stream is authenticated (SocketStuff.OpenMessageConnection):
    //                    64 bytes, magic number and checksum left at 0.
    // stream-capture.bin A whole session produced by the reference AuthenticatedStream.cs
    //                    itself, which this project links unmodified. See WriteCapture.
    class Program
    {
        private const string StreamPairingKey = "SYNTHETIC-STREAM-TEST";

        // Fixed hellos, so that the key derivation can be checked against a constant.
        private static byte[] FixedHello(bool isClient)
        {
            byte[] hello = new byte[38];
            "MWB\x01"u8.CopyTo(hello);
            hello[4] = 0; // message channel
            hello[5] = isClient ? (byte)1 : (byte)0;
            for (int i = 0; i < 32; i++)
            {
                hello[6 + i] = (byte)((isClient ? 0x00 : 0x20) + i);
            }

            return hello;
        }

        static void Main(string[] args)
        {
            string key = "opencode123!";

            // 1. Magic number (Encryption.Get24BitHash)
            byte[] keyBytes = new byte[32];
            for (int i = 0; i < 32; i++)
            {
                if (i < key.Length)
                {
                    keyBytes[i] = (byte)key[i];
                }
            }

            using (var sha = SHA512.Create())
            {
                byte[] hash = sha.ComputeHash(keyBytes);
                for (int i = 0; i < 50000; i++)
                {
                    hash = sha.ComputeHash(hash);
                }

                uint magic = (uint)((hash[0] << 23) + (hash[1] << 16) + (hash[63] << 8) + hash[2]);
                File.WriteAllBytes("magic.bin", BitConverter.GetBytes(magic));
            }

            // 2. Identification frame: new DATA { Type = Handshake, Src = (ID)2, MachineName = "WIN-REF" }
            byte[] packet = new byte[64];
            packet[0] = 126; // PackageType.Handshake
            packet[8] = 2; // Src
            byte[] nameBytes = Encoding.ASCII.GetBytes("WIN-REF".PadRight(32, ' '));
            Array.Copy(nameBytes, 0, packet, 32, 32);
            File.WriteAllBytes("handshake.bin", packet);

            // 3. Session keys for the fixed hellos, printed for MWBCryptoTests
            //    (the same call AuthenticatedStream.Open makes: 64 bytes, one key per direction)
            byte[] transcript = FixedHello(isClient: true).Concat(FixedHello(isClient: false)).ToArray();
            byte[] keys = new byte[64];
            Rfc2898DeriveBytes.Pbkdf2(StreamPairingKey, transcript, keys, 100000, HashAlgorithmName.SHA512);
            Console.WriteLine("Session keys for \"" + StreamPairingKey + "\" and the fixed hellos:");
            Console.WriteLine("  client -> server: " + Convert.ToHexString(keys.AsSpan(0, 32)).ToLowerInvariant());
            Console.WriteLine("  server -> client: " + Convert.ToHexString(keys.AsSpan(32, 32)).ToLowerInvariant());

            // 4. Whole session through the reference stream
            WriteCapture();

            Console.WriteLine("Fixtures written.");
        }

        // Layout of stream-capture.bin (all integers little endian):
        //   "MWBX" | version (1) | key length (2) | key (UTF-8)
        //   client hello (38) | server hello (38)
        //   chunk count (2) | chunk *: direction (1: 0 = client -> server, 1 = server -> client),
        //                            length (4), bytes
        // A chunk is one transport.Write of the reference stream, in wire order.
        // The plaintexts, per direction, in order:
        //   client -> server: "" (record 0), "abc", <handshake.bin frame>, "" (end of stream)
        //   server -> client: "" (record 0), "reply", "" (end of stream)
        private static void WriteCapture()
        {
            BlockingCollection<byte> requests = new();
            BlockingCollection<byte> replies = new();
            using PipeStream clientTransport = new(replies, requests);
            using PipeStream serverTransport = new(requests, replies);

            // Both endpoints authenticate at the same time.
            Task<AuthenticatedStream> clientTask = Task.Run(
                () => AuthenticatedStream.Open(clientTransport, isClient: true, isClipboard: false, StreamPairingKey));
            using AuthenticatedStream server = AuthenticatedStream.Open(serverTransport, isClient: false, isClipboard: false, StreamPairingKey);
            using AuthenticatedStream client = clientTask.Result;

            byte[] frame = File.ReadAllBytes("handshake.bin");
            client.Write("abc"u8);
            client.Write(frame);
            client.CompleteWriting();
            Drain(server, "abc"u8.ToArray().Concat(frame).ToArray());

            server.Write("reply"u8);
            server.CompleteWriting();
            Drain(client, "reply"u8.ToArray());

            using MemoryStream capture = new();
            using BinaryWriter writer = new(capture, Encoding.UTF8, leaveOpen: true);
            writer.Write("MWBX"u8);
            writer.Write((byte)1);
            writer.Write((ushort)StreamPairingKey.Length);
            writer.Write(Encoding.UTF8.GetBytes(StreamPairingKey));
            writer.Write(clientTransport.Written[0]);
            writer.Write(serverTransport.Written[0]);
            writer.Write((ushort)(clientTransport.Written.Count + serverTransport.Written.Count));
            WriteChunks(writer, direction: 0, clientTransport.Written);
            WriteChunks(writer, direction: 1, serverTransport.Written);
            writer.Flush();
            File.WriteAllBytes("stream-capture.bin", capture.ToArray());
        }

        private static void WriteChunks(BinaryWriter writer, byte direction, List<byte[]> chunks)
        {
            foreach (byte[] chunk in chunks)
            {
                writer.Write(direction);
                writer.Write(chunk.Length);
                writer.Write(chunk);
            }
        }

        private static void Drain(AuthenticatedStream stream, byte[] expected)
        {
            using MemoryStream received = new();
            byte[] buffer = new byte[5];
            int read;
            while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
            {
                received.Write(buffer, 0, read);
            }

            if (!received.ToArray().AsSpan().SequenceEqual(expected))
            {
                throw new InvalidOperationException("The reference stream did not round-trip the payloads.");
            }
        }
    }

    // Minimal in-memory duplex stream standing in for the TCP connection.
    internal sealed class PipeStream : Stream
    {
        private readonly BlockingCollection<byte> incoming;
        private readonly BlockingCollection<byte> outgoing;

        internal PipeStream(BlockingCollection<byte> incoming, BlockingCollection<byte> outgoing)
        {
            this.incoming = incoming;
            this.outgoing = outgoing;
        }

        internal List<byte[]> Written { get; } = new();

        public override bool CanRead => true;

        public override bool CanWrite => true;

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            for (int i = 0; i < count; i++)
            {
                buffer[offset + i] = incoming.Take();
            }

            return count;
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            byte[] data = buffer.AsSpan(offset, count).ToArray();
            Written.Add(data);
            foreach (byte value in data)
            {
                outgoing.Add(value);
            }
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                outgoing.CompleteAdding();
            }

            base.Dispose(disposing);
        }
    }
}

namespace MouseWithoutBorders.Core
{
    // The reference AuthenticatedStream.cs reads the pairing key from here for
    // its Socket overload, which this extractor does not use.
    internal static class Encryption
    {
        internal static string MyKey { get; set; } = string.Empty;
    }
}
