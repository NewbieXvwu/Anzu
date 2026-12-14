// SPDX-License-Identifier: GPL-3.0-or-later
// Framework and property-store smoke test run under app_process64 (#183).
public final class AppProcess {
    public static void main(String[] args) throws Exception {
        Class<?> props = Class.forName("android.os.SystemProperties");
        String abi = (String) props.getMethod("get", String.class)
                .invoke(null, "ro.product.cpu.abilist64");
        Class<?> binder = Class.forName("android.os.Binder");
        Class<?> process = Class.forName("android.os.Process");
        int pid = (Integer) process.getMethod("myPid").invoke(null);
        System.out.println(
                "Hello from app_process64 on Linux: abi=" + abi
                        + " binder=" + (binder != null)
                        + " pid_ok=" + (pid > 0));
    }
}
