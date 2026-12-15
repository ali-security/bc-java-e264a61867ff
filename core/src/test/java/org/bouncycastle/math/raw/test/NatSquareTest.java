package org.bouncycastle.math.raw.test;

import java.math.BigInteger;
import java.security.SecureRandom;

import org.bouncycastle.math.raw.Nat;
import org.bouncycastle.math.raw.Nat192;
import org.bouncycastle.math.raw.Nat224;
import org.bouncycastle.math.raw.Nat256;

import junit.framework.TestCase;

/**
 * Checks the fixed-size NatXXX.square implementations against BigInteger, including inputs that
 * trigger the carry propagation bug in the original implementations (CVE-2016-1000340).
 */
public class NatSquareTest extends TestCase
{
    private static final SecureRandom RANDOM = new SecureRandom();

    private static final int X_OFF = 3, ZZ_OFF = 5;

    public void testNat192Square_Random()
    {
        checkRandom(6);
    }

    public void testNat224Square_Random()
    {
        checkRandom(7);
    }

    public void testNat256Square_Random()
    {
        checkRandom(8);
    }

    public void testNat192Square_CarryBug()
    {
        checkCarryBug(6);
    }

    public void testNat224Square_CarryBug()
    {
        checkCarryBug(7);
    }

    public void testNat256Square_CarryBug()
    {
        checkCarryBug(8);
    }

    private void checkRandom(int len)
    {
        int COUNT = 1000;

        for (int i = 0; i < COUNT; ++i)
        {
            int[] x = Nat.create(len);
            for (int j = 0; j < len; ++j)
            {
                x[j] = RANDOM.nextInt();
            }

            checkSquare(len, x);
        }
    }

    private void checkCarryBug(int len)
    {
        int COUNT = 100;

        for (int i = 0; i < COUNT; ++i)
        {
            checkSquare(len, generateSquareInput_CarryBug(len));
        }
    }

    private void checkSquare(int len, int[] x)
    {
        BigInteger X = Nat.toBigInteger(len, x);
        BigInteger R = X.multiply(X);

        int[] zz = Nat.create(len * 2);
        square(len, x, zz);
        assertEquals(R, Nat.toBigInteger(len * 2, zz));

        int[] xx = Nat.create(X_OFF + len);
        System.arraycopy(x, 0, xx, X_OFF, len);
        int[] zzz = Nat.create(ZZ_OFF + len * 2);
        square(len, xx, X_OFF, zzz, ZZ_OFF);

        int[] zzOut = Nat.create(len * 2);
        System.arraycopy(zzz, ZZ_OFF, zzOut, 0, len * 2);
        assertEquals(R, Nat.toBigInteger(len * 2, zzOut));
    }

    /*
     * Input words chosen so that the intermediate column sums of the original square
     * implementations exceed 64 bits, losing a carry.
     */
    private int[] generateSquareInput_CarryBug(int len)
    {
        int[] x = Nat.create(len);
        x[0] = RANDOM.nextInt();
        x[1] = -1;
        x[2] = -1;
        x[3] = -1 << 16;
        x[4] = -1;
        return x;
    }

    private static void square(int len, int[] x, int[] zz)
    {
        switch (len)
        {
        case 6:
            Nat192.square(x, zz);
            break;
        case 7:
            Nat224.square(x, zz);
            break;
        case 8:
            Nat256.square(x, zz);
            break;
        default:
            throw new IllegalArgumentException("len");
        }
    }

    private static void square(int len, int[] x, int xOff, int[] zz, int zzOff)
    {
        switch (len)
        {
        case 6:
            Nat192.square(x, xOff, zz, zzOff);
            break;
        case 7:
            Nat224.square(x, xOff, zz, zzOff);
            break;
        case 8:
            Nat256.square(x, xOff, zz, zzOff);
            break;
        default:
            throw new IllegalArgumentException("len");
        }
    }
}
