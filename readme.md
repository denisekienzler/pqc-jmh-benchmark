# JMH Benchmarking project for key establishment algorithm parameter sets x25519, mlkem768, mlkem1024, sntrup761, and sntrup857.

*Developed as part of my Bachelor's thesis "Hybrid ratchet algorithms for quantum-resistant encrypted messaging: Comparing the different approaches by Signal and SimpleX" by Denise Kienzler*

## Summary

This benchmarking program uses Java Microbenchmark Harness to measure the average running time of keypair generation, encapsulation, decapsulation, and shared key agreement of the key establishment algorithm parameter sets x25519, mlkem768, mlkem1024, sntrup761, and sntrup857 from the Bouncy Castle provisional Java package.

## Usage

Download, unzip, & change directory:
`curl -L -o pqc-bench.zip https://github.com/denisekienzler/pqc-jmh-benchmark/archive/refs/heads/main.zip`
`unzip pqc-bench.zip`
`cd pqc-jmh-benchmark-main/`

Run:
`java -jar keygen-benchmark/target/benchmarks.jar`
`java -jar encapsulation-benchmark/target/benchmarks.jar`
`java -jar decapsulation-benchmark/target/benchmarks.jar`

For help:
`java -jar keygen-benchmark/target/benchmarks.jar --help`

My results (hardware specs in next chapter):
`less keygen-benchmark/results/keygen.txt`
`less encapsulation-benchmark/results/encap.txt`
`less decapsulation-benchmark/results/decap.txt`

## Excerpt from Bachelor's thesis

>As processing performance indicators, I separately benchmark the running time for the three different steps the KEM algorithms ML-KEM and Streamlined NTRU Prime follow: keypair generation, encapsulation, and decapsulation for the parameter sets mlkem768, mlkem1024, sntrup761, and sntrup857. Additionally, I measure the running time of the keypair generation and shared key agreement steps of the ECDH parameter set x25519 for comparison. Each step in turn consists of the three subroutines construction and initialization of the generator object, as well as  the generation of the step's target: either a keypair or an encapsulated, decapsulated, or agreed-upon secret. Note that a minor optimization would be to reuse and remove from the measurement the generator construction subroutine in the keypair generation step. I decide against this form of "premature optimization" (Knuth, 1974, p. 268) because it's a very small overhead that in real operation would complicate the code and potentially introduce complex bugs. As all of the cryptographic primitives in question are randomized algorithms, different executions will have varying running times such that a single measurement will not suffice to make a meaningful statement. Instead I opt for a statistical test by making multiple independent runs and measuring the average running time. A common number of independent trials for a statistical test is 30, however, in the area of software engineering over 1000 trials are recommended (Arcuri & Briand, 2011).

>As cryptographic library I utilize Bouncy Castle, a FIPS-certified open-source cryptographic library providing application programming interfaces (APIs) for use in cryptographic implementations in the programming languages Java, Kotlin, and C#. Besides being commonly used in production environments, it is also the only open-source library that provides APIs for each of the algorithms I analyze (Bouncy Castle, n.d.b, Specification & Interoperability). I choose Java as I am out of the three languages most familiar with it and the lightweight cryptographic packages org.bouncycastle.crypto and org.bouncycastle.pqc.crypto of the non-certified provisional Java package version 1.83  (Bouncy Castle, n.d.a, Java API Documentation) as the FIPS-certified packages don't include post-quantum cryptography as of yet. As benchmarking software I use Java Microbenchmark Harness (JMH) version 1.37 which provides the possibility to measure specific functions within a Java code base (OpenJDK, n.d.b, Java Microbenchmark Harness) and which itself depends on the open-source Java platform OpenJDK (n.d.c, OpenJDK) for which I use version 17.0.17 and on Apache (n.d.) Maven where I employ version 3.9.11. JMH includes the notion of "blackholes" to prevent compilers from automatic code optimization that would lead to non-representative measurements (OpenJDK, n.d.a, Blackhole.java, l. 153-252). As processor I utilize a CPU model AMD Ryzen 5 4500 6-Core processor with 2 threads per core, 1.2-4.2 GHz clockspeed, and 384 KiB level 1, 3 MiB level 2, and 8MiB level 3 cache with x86_64 architecture. For RAM I use two 8GiB DIMM DDR4 Synchronous Unbuffered 2133 MHz devices and for storage a Patriot Burst Elite SATA 3 SSD. The operating system I use is Debian 12 Bookworm with Linux kernel version 6.1.158-1.

>For each step of the cryptographic primitives that I want to measure, I opt to run 6 independent forks of 5 measurement iterations of 10 seconds each with the addition of 5 warm-up iterations of the same duration. This results in 30 independent runs with thousands of measurement iterations of each step. I use only one thread to prevent thread safety issues. All together, running the benchmarking code takes 2 hours and 20 minutes. The source code together with instructions can be found in appendix A. Each step of the primitives requires as input a random input value for which I chose the class SecureRandom which provides a FIPS-certified "cryptographically strong random number generator" (Java Version 25 API Specification, n.d.) and which is recommended in the Bouncy Castle specification (Bouncy Castle, n.d.b, Java API Documentation). However, I remove the generation of the random value from the measurement, as it isn't relevant to the algorithms under consideration and the method for which can be chosen by the developer.

## Creating one's own benchmark project (excerpt from appendix)

>This part of appendix A contains the instructions to recreate the JMH project for benchmarking the key establishment algorithms. As stated in the main body, I benchmarked the functions for key generation, encapsulation, decapsulation, and agreement of the different algorithm parameter sets from the cryptographic library Bouncy Castle. JMH depends on the packages Maven and OpenJDK. With those two installed on a Linux system, a JMH project is created by typing the following in a  Linux terminal on one line:

`mvn archetype:generate -DinteractiveMode=false -DarchetypeGroupId=org.openjdk.jmh -DarchetypeArtifactId=jmh-java-benchmark-archetype -DgroupId=org.benchmark -DartifactId=benchmark -Dversion=1.0`

>This will create a Maven project in a directory called benchmark with the required directory structure and some file stubs. The pom.xml file defining the Maven project needs to be edited to include the required Bouncy Castle library as dependency by adding the following lines in the content of the `<dependencies>` element.
        
        ```
        <dependency>
                <groupId>org.bouncycastle</groupId>
                <artifactId>bcprov-jdk18on</artifactId>
                <version>1.83</version>
        </dependency>
        ```
        
>At the very end of the src subdirectory path of the project, the Java source file MyBenchmark.java should be altered to contain the respective source code snippets below and renamed to the respective class name. Each key establishment step benchmarked, keypair generation, encapsulation, and decapsulation, should have it's own JMH project to clearly separate the code basis. The key agreement step of x25519 can be benchmarked as  part of encapsulation or decapsulation of the KEM algorithms as they don't overlap. Once the source code is completed, the package can be compiled with the terminal command:

`mvn package`

## License

GPL-3.0-or-later. Code must include Copyright note by Oracle America.
