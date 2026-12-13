// SPDX-License-Identifier: Apache-2.0
public class Hello {
    public static void main(String[] args) {
        StringBuilder primes = new StringBuilder();
        for (int n = 2, found = 0; found < 10; n++) {
            boolean prime = true;
            for (int d = 2; d * d <= n; d++) {
                if (n % d == 0) {
                    prime = false;
                    break;
                }
            }
            if (prime) {
                primes.append(found++ == 0 ? "" : " ").append(n);
            }
        }
        System.out.println("Hello from ART on " + System.getProperty("os.name") + ": " + primes);
    }
}
