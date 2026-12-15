package org.bouncycastle.asn1.test;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;

import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DERBMPString;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.util.test.SimpleTest;

/**
 * Regression coverage for the definite-length materialization allocation guard in
 * {@code DefiniteLengthInputStream.toByteArray()}. When {@code ASN1InputStream} wraps a raw
 * (non-array, non-file) stream, the per-object limit falls back to {@code Runtime.maxMemory}
 * ({@code StreamUtil.findLimit}), so allocating the full declared length up front let a short
 * crafted header - an OCTET STRING declaring a near-heap length with no body - drive an
 * OutOfMemoryError before any data was read (CWE-789). The buffer is now grown as bytes actually
 * arrive: a short input allocates only a bounded working buffer, a well-formed object still
 * materializes correctly, and a truncated object still fails with the established
 * "DEF length ... object truncated by ..." EOFException.
 */
public class DefiniteLengthAllocationTest
    extends SimpleTest
{
    public String getName()
    {
        return "DefiniteLengthAllocation";
    }

    public void performTest()
        throws Exception
    {
        testDeclaredLengthNotAllocatedUpFront();
        testTruncatedObjectReportsExpectedMessage();
        testShortHeaderNearHeapLength();
        testBitStringDeclaredLengthNotAllocatedUpFront();
        testBMPStringDeclaredLengthNotAllocatedUpFront();
        testBitStringShortHeaderNearHeapLength();
        testBMPStringShortHeaderNearHeapLength();
    }

    /**
     * A large declared length must not be requested (and therefore allocated) in a single up-front
     * read: the eager {@code new byte[length]} asked the stream for the whole declared length at
     * once, whereas the guard reads into a bounded, incrementally grown buffer.
     */
    private void testDeclaredLengthNotAllocatedUpFront()
        throws IOException
    {
        int declaredLength = 1 << 20;   // 1 MiB - comfortably past the bounded working buffer

        // OCTET STRING (tag 0x04), long-form length 0x100000, followed by a full body.
        byte[] input = new byte[5 + declaredLength];
        input[0] = (byte)0x04;
        input[1] = (byte)0x83;          // long form, 3 length octets
        input[2] = (byte)0x10;
        input[3] = (byte)0x00;
        input[4] = (byte)0x00;

        RecordingStream in = new RecordingStream(input);
        ASN1OctetString octets = (ASN1OctetString)new ASN1InputStream(in).readObject();

        isTrue("octet string did not materialize to the declared length",
            octets.getOctets().length == declaredLength);
        isTrue("first bulk read requested the full declared length (" + in.firstBulkReadLength + ")",
            in.firstBulkReadLength >= 0 && in.firstBulkReadLength < declaredLength);
    }

    /**
     * A definite-length object whose stream ends early still fails with the exact truncation
     * message the eager read produced (the message text is asserted elsewhere in the suite).
     */
    private void testTruncatedObjectReportsExpectedMessage()
    {
        int declaredLength = 1 << 20;
        int bodySupplied = 10;

        byte[] input = new byte[5 + bodySupplied];
        input[0] = (byte)0x04;
        input[1] = (byte)0x83;
        input[2] = (byte)0x10;
        input[3] = (byte)0x00;
        input[4] = (byte)0x00;

        try
        {
            new ASN1InputStream(new RecordingStream(input)).readObject();
            fail("no exception on truncated definite-length object");
        }
        catch (EOFException e)
        {
            String expected = "DEF length " + declaredLength + " object truncated by " + (declaredLength - bodySupplied);
            isTrue("unexpected truncation message: " + e.getMessage(), expected.equals(e.getMessage()));
        }
        catch (IOException e)
        {
            fail("unexpected exception: " + e);
        }
    }

    /**
     * A 6-byte OCTET STRING header over a raw stream declaring a near-heap length (just under the
     * Runtime.maxMemory fallback limit) with no body must fail with the truncation EOFException
     * rather than attempting a heap-sized allocation (OutOfMemoryError) before any data is read.
     */
    private void testShortHeaderNearHeapLength()
    {
        int declaredLength = (int)Math.min(Runtime.getRuntime().maxMemory() - 1, (long)Integer.MAX_VALUE - 1);

        // OCTET STRING (tag 0x04), long-form length with 4 length octets, no body.
        byte[] input = new byte[6];
        input[0] = (byte)0x04;
        input[1] = (byte)0x84;
        input[2] = (byte)(declaredLength >>> 24);
        input[3] = (byte)(declaredLength >>> 16);
        input[4] = (byte)(declaredLength >>> 8);
        input[5] = (byte)declaredLength;

        try
        {
            new ASN1InputStream(new RecordingStream(input)).readObject();
            fail("no exception on truncated near-heap definite-length object");
        }
        catch (EOFException e)
        {
            String expected = "DEF length " + declaredLength + " object truncated by " + declaredLength;
            isTrue("unexpected truncation message: " + e.getMessage(), expected.equals(e.getMessage()));
        }
        catch (IOException e)
        {
            fail("unexpected exception: " + e);
        }
    }

    /**
     * A BIT STRING is materialized outside toByteArray() in this version
     * ({@code DERBitString.fromInputStream}); its content must not be requested (and therefore
     * allocated) at the full declared length in a single up-front read either.
     */
    private void testBitStringDeclaredLengthNotAllocatedUpFront()
        throws IOException
    {
        int contentLength = 1 << 20;
        int declaredLength = contentLength + 1;   // pad-bits octet + content

        // BIT STRING (tag 0x03), long-form length 0x100001, pad bits 0, followed by a full body.
        byte[] input = new byte[5 + declaredLength];
        input[0] = (byte)0x03;
        input[1] = (byte)0x83;
        input[2] = (byte)0x10;
        input[3] = (byte)0x00;
        input[4] = (byte)0x01;
        input[5] = (byte)0x00;

        RecordingStream in = new RecordingStream(input);
        DERBitString bits = (DERBitString)new ASN1InputStream(in).readObject();

        isTrue("bit string did not materialize to the declared length",
            bits.getBytes().length == contentLength && bits.getPadBits() == 0);
        isTrue("first bulk read requested the full BIT STRING content length (" + in.firstBulkReadLength + ")",
            in.firstBulkReadLength >= 0 && in.firstBulkReadLength < contentLength);
    }

    /**
     * A BMPString is materialized outside toByteArray() in this version
     * ({@code ASN1InputStream.getBMPCharBuffer}); it must read its content through the bounded,
     * incrementally grown buffer rather than sizing a char[] from the header up front.
     */
    private void testBMPStringDeclaredLengthNotAllocatedUpFront()
        throws IOException
    {
        int declaredLength = 1 << 20;

        // BMPString (tag 0x1E), long-form length 0x100000, followed by a full body of 'A' characters.
        byte[] input = new byte[5 + declaredLength];
        input[0] = (byte)0x1E;
        input[1] = (byte)0x83;
        input[2] = (byte)0x10;
        input[3] = (byte)0x00;
        input[4] = (byte)0x00;
        for (int i = 5; i < input.length; i += 2)
        {
            input[i + 1] = (byte)'A';
        }

        RecordingStream in = new RecordingStream(input);
        DERBMPString bmp = (DERBMPString)new ASN1InputStream(in).readObject();

        String s = bmp.getString();
        isTrue("BMPString did not materialize to the declared length",
            s.length() == declaredLength / 2 && s.charAt(0) == 'A' && s.charAt(s.length() - 1) == 'A');
        isTrue("BMPString content not read through a bounded bulk read (" + in.firstBulkReadLength + ")",
            in.firstBulkReadLength >= 0 && in.firstBulkReadLength < declaredLength);
    }

    /**
     * A 7-byte BIT STRING encoding (header plus pad-bits octet) declaring a near-heap length must
     * fail with the truncation EOFException rather than attempting a heap-sized allocation.
     */
    private void testBitStringShortHeaderNearHeapLength()
    {
        int declaredLength = (int)Math.min(Runtime.getRuntime().maxMemory() - 1, (long)Integer.MAX_VALUE - 1);

        // BIT STRING (tag 0x03), long-form length with 4 length octets, pad bits 0, no content.
        byte[] input = new byte[7];
        input[0] = (byte)0x03;
        input[1] = (byte)0x84;
        input[2] = (byte)(declaredLength >>> 24);
        input[3] = (byte)(declaredLength >>> 16);
        input[4] = (byte)(declaredLength >>> 8);
        input[5] = (byte)declaredLength;
        input[6] = (byte)0x00;

        try
        {
            new ASN1InputStream(new RecordingStream(input)).readObject();
            fail("no exception on truncated near-heap BIT STRING");
        }
        catch (EOFException e)
        {
            String expected = "DEF length " + declaredLength + " object truncated by " + (declaredLength - 1);
            isTrue("unexpected truncation message: " + e.getMessage(), expected.equals(e.getMessage()));
        }
        catch (IOException e)
        {
            fail("unexpected exception: " + e);
        }
    }

    /**
     * A 6-byte BMPString header declaring a near-heap length with no body must fail with the
     * truncation EOFException rather than attempting a heap-sized char[] allocation.
     */
    private void testBMPStringShortHeaderNearHeapLength()
    {
        int declaredLength = (int)Math.min(Runtime.getRuntime().maxMemory() - 1, (long)Integer.MAX_VALUE - 1) & ~1;

        // BMPString (tag 0x1E), long-form length with 4 length octets, no body.
        byte[] input = new byte[6];
        input[0] = (byte)0x1E;
        input[1] = (byte)0x84;
        input[2] = (byte)(declaredLength >>> 24);
        input[3] = (byte)(declaredLength >>> 16);
        input[4] = (byte)(declaredLength >>> 8);
        input[5] = (byte)declaredLength;

        try
        {
            new ASN1InputStream(new RecordingStream(input)).readObject();
            fail("no exception on truncated near-heap BMPString");
        }
        catch (EOFException e)
        {
            String expected = "DEF length " + declaredLength + " object truncated by " + declaredLength;
            isTrue("unexpected truncation message: " + e.getMessage(), expected.equals(e.getMessage()));
        }
        catch (IOException e)
        {
            fail("unexpected exception: " + e);
        }
    }

    private void isTrue(String message, boolean condition)
    {
        if (!condition)
        {
            fail(message);
        }
    }

    /**
     * A generic InputStream (so StreamUtil.findLimit takes the Runtime.maxMemory fallback) that
     * records the size of the first bulk read(byte[], int, int) request.
     */
    private static final class RecordingStream
        extends InputStream
    {
        private final byte[] data;
        private int pos = 0;
        int firstBulkReadLength = -1;

        RecordingStream(byte[] data)
        {
            this.data = data;
        }

        public int read()
        {
            return pos < data.length ? (data[pos++] & 0xFF) : -1;
        }

        public int read(byte[] buf, int off, int len)
        {
            if (firstBulkReadLength < 0)
            {
                firstBulkReadLength = len;
            }
            if (pos >= data.length)
            {
                return -1;
            }
            int n = Math.min(len, data.length - pos);
            System.arraycopy(data, pos, buf, off, n);
            pos += n;
            return n;
        }
    }

    public static void main(String[] args)
    {
        runTest(new DefiniteLengthAllocationTest());
    }
}
