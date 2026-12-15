package org.bouncycastle.crypto.tls.test;

import java.io.IOException;
import java.security.SecureRandom;

import junit.framework.TestCase;

import org.bouncycastle.crypto.tls.DTLSClientProtocol;
import org.bouncycastle.crypto.tls.DTLSServerProtocol;
import org.bouncycastle.crypto.tls.DatagramTransport;
import org.bouncycastle.crypto.tls.HandshakeType;
import org.bouncycastle.crypto.tls.TlsUtils;

/**
 * CVE-2026-59646: the DTLS handshake reassembler must not accept a handshake message whose declared
 * length exceeds the peer's maximum handshake message size (32768 by default). Before the fix the
 * reassembly buffer was allocated from the attacker-controlled 24-bit length.
 */
public class DTLSHandshakeLimitTest
    extends TestCase
{
    private static final int DECLARED_LENGTH = 40000;
    private static final int FRAGMENT_LENGTH = 1000;

    static class EndOfInput
        extends RuntimeException
    {
    }

    /**
     * Delivers a complete (all-zero) handshake message of the given type that declares
     * DECLARED_LENGTH bytes, in fragments, and then ends the handshake with EndOfInput.
     */
    static class OversizedHandshakeMessageTransport
        implements DatagramTransport
    {
        private final short msgType;
        private int offset = 0;
        private long recordSeq = 0;
        private boolean endReached = false;

        OversizedHandshakeMessageTransport(short msgType)
        {
            this.msgType = msgType;
        }

        boolean isEndReached()
        {
            return endReached;
        }

        public int getReceiveLimit()
        {
            return 1500;
        }

        public int getSendLimit()
        {
            return 1500;
        }

        public int receive(byte[] buf, int off, int len, int waitMillis)
            throws IOException
        {
            if (offset >= DECLARED_LENGTH)
            {
                endReached = true;
                throw new EndOfInput();
            }

            int fragmentLength = Math.min(FRAGMENT_LENGTH, DECLARED_LENGTH - offset);
            int recordLength = 12 + fragmentLength;

            byte[] record = new byte[13 + recordLength];
            TlsUtils.writeUint8((short)22, record, 0);          // handshake
            record[1] = (byte)0xFE;
            record[2] = (byte)0xFF;                             // DTLS 1.0
            TlsUtils.writeUint16(0, record, 3);                 // epoch
            TlsUtils.writeUint48(recordSeq++, record, 5);
            TlsUtils.writeUint16(recordLength, record, 11);

            TlsUtils.writeUint8(msgType, record, 13);
            TlsUtils.writeUint24(DECLARED_LENGTH, record, 14);
            TlsUtils.writeUint16(0, record, 17);                // message_seq
            TlsUtils.writeUint24(offset, record, 19);
            TlsUtils.writeUint24(fragmentLength, record, 22);

            offset += fragmentLength;

            System.arraycopy(record, 0, buf, off, record.length);
            return record.length;
        }

        public void send(byte[] buf, int off, int len)
            throws IOException
        {
        }

        public void close()
            throws IOException
        {
        }
    }

    public void testOversizedHandshakeMessageIsIgnored()
        throws Exception
    {
        DTLSServerProtocol serverProtocol = new DTLSServerProtocol(new SecureRandom());
        OversizedHandshakeMessageTransport transport = new OversizedHandshakeMessageTransport(
            HandshakeType.client_hello);

        try
        {
            serverProtocol.accept(new MockDTLSServer(), transport);
            fail("accept() must not complete");
        }
        catch (Exception e)
        {
            /*
             * accept() reports a RuntimeException from the transport as internal_error (without a
             * cause), so check that the transport ran out of input: that means the oversized message
             * was never reassembled or processed.
             */
            if (!(e instanceof EndOfInput) && !transport.isEndReached())
            {
                fail("oversized handshake message was reassembled and processed: " + e);
            }
        }
    }

    public void testOversizedServerHandshakeMessageIsIgnoredByClient()
        throws Exception
    {
        DTLSClientProtocol clientProtocol = new DTLSClientProtocol(new SecureRandom());
        OversizedHandshakeMessageTransport transport = new OversizedHandshakeMessageTransport(
            HandshakeType.server_hello);

        try
        {
            clientProtocol.connect(new MockDTLSClient(null), transport);
            fail("connect() must not complete");
        }
        catch (Exception e)
        {
            /*
             * connect() reports a RuntimeException from the transport as internal_error (without a
             * cause), so check that the transport ran out of input: that means the oversized message
             * was never reassembled or processed.
             */
            if (!(e instanceof EndOfInput) && !transport.isEndReached())
            {
                fail("oversized handshake message was reassembled and processed: " + e);
            }
        }
    }
}
