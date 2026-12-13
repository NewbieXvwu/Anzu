// SPDX-License-Identifier: Apache-2.0
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;

// Exercises the interpreter's dex instructions and prints results that do not
// depend on the virtual machine, so the output can be compared with a JVM's.
public class Opcodes {
    interface Shape {
        int area();
        default String describe() { return "shape of area " + area(); }
        String toString();
    }

    static class Rect implements Shape {
        final int w, h;
        Rect(int w, int h) { this.w = w; this.h = h; }
        public int area() { return w * h; }
        @Override public String toString() { return "Rect " + w + "x" + h; }
    }

    static class Square extends Rect {
        Square(int s) { super(s, s); }
        @Override public String describe() { return "square, " + super.describe(); }
        @Override public String toString() { return "Square " + w; }
    }

    static class Fields {
        boolean z; byte b; char c; short s; int i; long j; float f; double d; Object l;
        volatile int vi; volatile long vj; volatile Object vl;
        static boolean sz; static byte sb; static char sc; static short ss; static int si;
        static long sj; static float sf; static double sd; static Object sl;
        static volatile int svi; static volatile long svj; static volatile Object svl;
    }

    static class Lazy {
        static final StringBuilder LOG = new StringBuilder();
        static int value;
        static { value = 42; LOG.append("initialized"); }
        static int get() { return value; }
    }

    static class Node {
        final int value; Node next; int[] payload;
        Node(int value, Node next) { this.value = value; this.next = next; payload = new int[value % 7 + 1]; }
    }

    static long checksum = 17;

    static void out(String name, long value) {
        checksum = checksum * 31 + value + name.length();
        System.out.println(name + ": " + value);
    }

    static void out(String name, String value) {
        checksum = checksum * 31 + value.length() + name.length();
        System.out.println(name + ": " + value);
    }

    static int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

    static long many(int a, long b, float c, double d, Object e, int f, long g, char h, short i,
                     byte j, boolean k, double l) {
        return a + b + (long) c + (long) d + (e == null ? 0 : 1) + f + g + h + i + j + (k ? 1 : 0)
                + (long) l;
    }

    long instanceMany(int a, int b, int c, int d, int e, int f, int g) {
        return (long) a * b + c * d + e * f + g;
    }

    static void arithmetic() {
        int a = 1234567, b = -89;
        out("int", a + b ^ a * b - (a / b) + (a % b) + (a & b) + (a | b) + (~a) + (-b));
        out("int shifts", (a << 7) + (a >> 3) + (b >>> 5) + (b << 33) + (a >> -1));
        out("int lit", (a + 300) * 7 / 3 % 1000 - (a & 0xff) + (a | 0x7000) ^ 0x55);
        long x = 0x123456789abcdefL, y = -987654321L;
        out("long", x + y ^ x * y - (x / y) + (x % y) + (x & y) + (x | y) + (~x) + (-y));
        out("long shifts", (x << 13) + (x >> 7) + (y >>> 9) + (y << 65));
        float f = 3.75f, g = -0.125f;
        out("float", Float.floatToRawIntBits(f + g * f - f / g + f % g));
        double d = 2.5e10, e = -3.0e-7;
        out("double", Double.doubleToRawLongBits(d + e * d - d / e + d % e));
        out("conversions", (long) f + (int) d + (long) (float) x + (int) (byte) a + (char) b
                + (short) a + (int) 1e20 + (long) Double.NaN + (int) Float.NEGATIVE_INFINITY
                + Double.doubleToRawLongBits((double) x) + Float.floatToRawIntBits((float) y));
        double nan = Double.NaN;
        out("compares", (nan < 1 ? 1 : 0) + (nan > 1 ? 2 : 0) + (f < g ? 4 : 0) + (x < y ? 8 : 0)
                + (d >= e ? 16 : 0) + Long.compare(x, y) * 32 + Float.compare(f, f) * 64);
        try {
            out("div zero", a / (b + 89));
        } catch (ArithmeticException ex) {
            out("div zero", ex.getClass().getSimpleName());
        }
        try {
            out("rem zero", x % (y - y));
        } catch (ArithmeticException ex) {
            out("rem zero", ex.getClass().getSimpleName());
        }
        out("min overflow", Integer.MIN_VALUE / -1 + Long.MIN_VALUE % -1L);
    }

    static void arrays() {
        boolean[] zs = {true, false, true};
        byte[] bs = {-1, 2, -3, 4};
        char[] cs = {'a', 'z', '￿'};
        short[] ss = {-32768, 1, 32767};
        int[] is = new int[100];
        long[] js = {Long.MIN_VALUE, 1, Long.MAX_VALUE};
        float[] fs = {1.5f, -2.5f};
        double[] ds = {1e300, -1e-300};
        String[] strs = new String[5];
        long sum = 0;
        for (int i = 0; i < is.length; i++) {
            is[i] = i * i;
        }
        for (int i = 0; i < is.length; i++) {
            sum += is[i];
        }
        for (boolean z : zs) sum += z ? 1 : 0;
        for (byte v : bs) sum += v;
        for (char v : cs) sum += v;
        for (short v : ss) sum += v;
        for (long v : js) sum ^= v;
        for (float v : fs) sum += Float.floatToRawIntBits(v);
        for (double v : ds) sum += Double.doubleToRawLongBits(v);
        bs[1] = (byte) 200; cs[0] = 'q'; ss[2] = (short) 70000; zs[1] = true; fs[0] *= 3; ds[1] /= 2;
        js[1] = js[0] + js[2];
        sum += bs[1] + cs[0] + ss[2] + (zs[1] ? 1 : 0) + Float.floatToRawIntBits(fs[0])
                + Double.doubleToRawLongBits(ds[1]) + js[1];
        for (int i = 0; i < strs.length; i++) {
            strs[i] = "s" + i;
        }
        Object[] objects = strs;
        sum += objects.length + strs[3].length() + (objects[4] == strs[4] ? 1 : 0);
        out("arrays", sum);
        int[][] grid = new int[3][4];
        grid[2][3] = 7;
        int[] row = {grid.length, grid[0].length, grid[2][3], is[10]};
        out("multi", row[0] * 1000 + row[1] * 100 + row[2] * 10 + row[3]);
        int p = row[1], q = row[2];
        int[] filled = new int[] {p, q, p + q, p * q, p - q};
        out("filled", filled[0] + filled[1] * 10 + filled[2] * 100 + filled[3] * 1000 + filled[4]);
        Object[] mixed = new Integer[2];
        try {
            mixed[0] = "not an integer";
            out("array store", "no exception");
        } catch (ArrayStoreException ex) {
            out("array store", ex.getClass().getSimpleName());
        }
        mixed[1] = null;
        try {
            out("index", is[100]);
        } catch (ArrayIndexOutOfBoundsException ex) {
            out("index", ex.getClass().getSimpleName());
        }
        try {
            out("negative size", new int[p - 10].length);
        } catch (NegativeArraySizeException ex) {
            out("negative size", ex.getClass().getSimpleName());
        }
    }

    static void fields() {
        Fields o = new Fields();
        o.z = true; o.b = -7; o.c = 'X'; o.s = -300; o.i = 1 << 30; o.j = -1L << 40;
        o.f = 0.1f; o.d = 0.2; o.l = "object"; o.vi = 5; o.vj = 6; o.vl = o;
        Fields.sz = true; Fields.sb = 8; Fields.sc = 'Y'; Fields.ss = 301; Fields.si = -9;
        Fields.sj = 1L << 50; Fields.sf = 0.3f; Fields.sd = 0.4; Fields.sl = o;
        Fields.svi = 10; Fields.svj = 11; Fields.svl = "static";
        long sum = (o.z ? 1 : 0) + o.b + o.c + o.s + o.i + o.j + Float.floatToRawIntBits(o.f)
                + Double.doubleToRawLongBits(o.d) + ((String) o.l).length() + o.vi + o.vj
                + (o.vl == o ? 1 : 0);
        sum += (Fields.sz ? 1 : 0) + Fields.sb + Fields.sc + Fields.ss + Fields.si + Fields.sj
                + Float.floatToRawIntBits(Fields.sf) + Double.doubleToRawLongBits(Fields.sd)
                + (Fields.sl == o ? 1 : 0) + Fields.svi + Fields.svj
                + ((String) Fields.svl).length();
        out("fields", sum);
        out("class init", Lazy.LOG.length() + ":" + Lazy.get());
    }

    static void objects() {
        Shape[] shapes = {new Rect(2, 3), new Square(4), null};
        StringBuilder sb = new StringBuilder();
        for (Shape shape : shapes) {
            if (shape instanceof Square) sb.append("[square]");
            if (shape instanceof Rect) sb.append("[rect]");
            if (shape != null) {
                sb.append(shape.area()).append(' ').append(shape.describe()).append(' ')
                        .append(shape.toString()).append(';');
            }
        }
        out("dispatch", sb.toString());
        Object o = shapes[0];
        try {
            Square s = (Square) o;
            out("cast", s.area());
        } catch (ClassCastException ex) {
            out("cast", ex.getClass().getSimpleName());
        }
        Object array = new String[] {"x"};
        out("array casts", (array instanceof Object[] ? 1 : 0) + (array instanceof String[] ? 2 : 0)
                + (array instanceof Integer[] ? 4 : 0) + (array instanceof int[] ? 8 : 0)
                + ((Object[]) array).length * 16);
        Runnable r = () -> sb.setLength(0);
        r.run();
        out("lambda", sb.length());
        out("string init", new String(new char[] {'n', 't', 'e', 'r', 'p'}, 1, 3));
        out("string switch", sw("beta") + sw("gamma") + sw("delta") + sw("alpha"));
        out("packed switch", pk(0) + pk(1) + pk(2) + pk(3) + pk(-1) + pk(100));
        out("sparse switch", sp(-1000) + sp(7) + sp(1 << 20) + sp(8));
        out("calls", fib(20) + many(1, 2L, 3.5f, 4.5, null, 6, 7L, 'c', (short) 9, (byte) 10,
                true, 12.5) + new Opcodes().instanceMany(1, 2, 3, 4, 5, 6, 7));
        out("boxing", Integer.valueOf(127) == Integer.valueOf(127) ? "cached" : "fresh");
        out("const class", Opcodes.class.getName() + " " + int[].class.getName());
    }

    static int sw(String s) {
        switch (s) {
            case "alpha": return 1;
            case "beta": return 20;
            case "gamma": return 300;
            default: return 4000;
        }
    }

    static int pk(int v) {
        switch (v) {
            case 0: return 1;
            case 1: return 10;
            case 2: return 100;
            case 3: return 1000;
            default: return 10000;
        }
    }

    static int sp(int v) {
        switch (v) {
            case -1000: return 1;
            case 7: return 10;
            case 1 << 20: return 100;
            default: return 1000;
        }
    }

    static int depth(int n) {
        if (n == 0) throw new IllegalStateException("bottom");
        try {
            return depth(n - 1);
        } finally {
            checksum++;
        }
    }

    static void exceptions() {
        int caught = 0;
        int[] nullArray = null;
        Rect nullRect = null;
        Shape nullShape = null;
        Object nullObject = null;
        try { caught += nullArray[0]; } catch (NullPointerException ex) { caught += 1; }
        try { nullArray[0] = 1; } catch (NullPointerException ex) { caught += 2; }
        try { caught += nullArray.length; } catch (NullPointerException ex) { caught += 4; }
        try { caught += nullRect.w; } catch (NullPointerException ex) { caught += 8; }
        try { caught += nullRect.area(); } catch (NullPointerException ex) { caught += 16; }
        try { caught += nullShape.area(); } catch (NullPointerException ex) { caught += 32; }
        try { caught += nullObject.hashCode(); } catch (NullPointerException ex) { caught += 64; }
        try {
            synchronized (nullObject) { caught += 1000; }
        } catch (NullPointerException ex) {
            caught += 128;
        }
        try {
            throw null;
        } catch (NullPointerException ex) {
            caught += 256;
        }
        try {
            depth(30);
        } catch (IllegalStateException ex) {
            caught += ex.getMessage().length() * 512;
        }
        out("exceptions", caught);
    }

    static void monitors() throws InterruptedException {
        final int[] counter = new int[1];
        final Object lock = new Object();
        Thread[] threads = new Thread[4];
        for (int t = 0; t < threads.length; t++) {
            threads[t] = new Thread(() -> {
                for (int i = 0; i < 20000; i++) {
                    synchronized (lock) {
                        counter[0]++;
                    }
                }
            });
            threads[t].start();
        }
        for (Thread thread : threads) {
            thread.join();
        }
        out("monitors", counter[0]);
    }

    // Allocates enough to make the collector move objects while this frame
    // holds references to them in dex registers.
    static void collection() {
        Node head = null;
        long expected = 0;
        for (int round = 0; round < 40; round++) {
            Node local = null;
            for (int i = 0; i < 20000; i++) {
                local = new Node(i, local);
            }
            head = new Node(round, head);
            expected += round;
            head.payload = new int[] {round, round * 2};
        }
        long sum = 0;
        for (Node n = head; n != null; n = n.next) {
            sum += n.value + n.payload[0];
        }
        out("collection", sum + " of " + expected * 2);
    }

    static void methodHandles() throws Throwable {
        MethodHandle mh = MethodHandles.lookup().findStatic(Opcodes.class, "fib",
                MethodType.methodType(int.class, int.class));
        out("invoke-polymorphic", (int) mh.invokeExact(15));
    }

    public static void main(String[] args) throws Throwable {
        arithmetic();
        arrays();
        fields();
        objects();
        exceptions();
        monitors();
        collection();
        methodHandles();
        System.out.println("checksum: " + checksum);
    }
}
