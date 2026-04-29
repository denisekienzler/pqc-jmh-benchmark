/*
 * Copyright (c) 2014, Oracle America, Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 *  * Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 *  * Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 *  * Neither the name of Oracle nor the names of its contributors may be used
 *    to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF
 * THE POSSIBILITY OF SUCH DAMAGE.
 */

package org.benchmark;

// Bouncy Castle
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.SecretWithEncapsulation;

// x25519
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator;
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters;
import org.bouncycastle.crypto.agreement.X25519Agreement;

// sntrup
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKeyPairGenerator;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeParameters;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKEMGenerator;

// mlkem
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;

// Other
import org.openjdk.jmh.annotations.*;
import java.security.SecureRandom;
import java.util.concurrent.TimeUnit;

@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Fork(6)

@State(Scope.Thread)
public class EncapsulationTime {
	
	// Variables
	private SecureRandom r;
	
	private AsymmetricKeyParameter x25519skA;
	private AsymmetricKeyParameter x25519pkB;
	byte[] x25519secret = new byte[32];			// byte array to store shared secret in x25519
        	
	private AsymmetricCipherKeyPair sntrup761keypair;
	private AsymmetricCipherKeyPair sntrup857keypair;
	
	private AsymmetricCipherKeyPair mlkem768keypair;
	private AsymmetricCipherKeyPair mlkem1024keypair;
	
	@Setup(Level.Iteration) 	// different random value per iteration
	public void setupRandom() {
		r = new SecureRandom();
	}
	
	// ECDH key agreement for comparison
	@Setup(Level.Iteration)
	public void x25519setup() {						// generate a private and public key of two parties, Alice and Bob
	        // generate private key for Alice
	        X25519KeyPairGenerator keygenA = new X25519KeyPairGenerator();
	        keygenA.init(new X25519KeyGenerationParameters(new SecureRandom()));
		x25519skA = keygenA.generateKeyPair().getPrivate(); 
		// generate public key for Bob
	        X25519KeyPairGenerator keygenB = new X25519KeyPairGenerator();
	        keygenB.init(new X25519KeyGenerationParameters(new SecureRandom()));
		x25519pkB = keygenB.generateKeyPair().getPublic();
	}
	
	@Benchmark
	public byte[] x25519agreement() {					// use Alice's private and Bob's public key to agree to a shared secret
		X25519Agreement agree = new X25519Agreement();			
		agree.init(x25519skA);
		agree.calculateAgreement(x25519pkB, x25519secret, 0);
		return x25519secret;
	}
	
	// Streamlined NTRU Prime
	@Setup(Level.Iteration)	
	public void sntrup761setup() {						// generate a key pair
		SNTRUPrimeKeyPairGenerator keygen = new SNTRUPrimeKeyPairGenerator();
		keygen.init(new SNTRUPrimeKeyGenerationParameters(new SecureRandom(), SNTRUPrimeParameters.sntrup761));
		sntrup761keypair = keygen.generateKeyPair();
	}

	@Benchmark
	public SecretWithEncapsulation sntrup761() {
		SNTRUPrimeKEMGenerator kemgen = new SNTRUPrimeKEMGenerator(r);		// construct a KEM generator from a random value
		return kemgen.generateEncapsulated(sntrup761keypair.getPublic());	// encapsulate a secret using encapsulation key
	}
	
	@Setup(Level.Iteration)	
	public void sntrup857setup() {
		SNTRUPrimeKeyPairGenerator keygen = new SNTRUPrimeKeyPairGenerator();
		keygen.init(new SNTRUPrimeKeyGenerationParameters(new SecureRandom(), SNTRUPrimeParameters.sntrup857));
		sntrup857keypair = keygen.generateKeyPair();
	}
		
	@Benchmark
	public SecretWithEncapsulation sntrup857() {
		SNTRUPrimeKEMGenerator kemgen = new SNTRUPrimeKEMGenerator(r);		
		return kemgen.generateEncapsulated(sntrup857keypair.getPublic());
	}

	// ML-KEM
	@Setup(Level.Iteration)		
	public void mlkem768setup() {
		MLKEMKeyPairGenerator keygen = new MLKEMKeyPairGenerator();
		keygen.init(new MLKEMKeyGenerationParameters(new SecureRandom(), MLKEMParameters.ml_kem_768));
		mlkem768keypair = keygen.generateKeyPair();
	}

	@Benchmark
	public SecretWithEncapsulation mlkem768() {
		MLKEMGenerator kemgen = new MLKEMGenerator(r);		
		return kemgen.generateEncapsulated(mlkem768keypair.getPublic());
	}
	
	@Setup(Level.Iteration)		
	public void mlkem1024setup() {
		MLKEMKeyPairGenerator keygen = new MLKEMKeyPairGenerator();
		keygen.init(new MLKEMKeyGenerationParameters(new SecureRandom(), MLKEMParameters.ml_kem_1024));
		mlkem1024keypair = keygen.generateKeyPair();
	}
	
	@Benchmark
	public SecretWithEncapsulation mlkem1024() {
		MLKEMGenerator kemgen = new MLKEMGenerator(r);
		return kemgen.generateEncapsulated(mlkem1024keypair.getPublic());
	}
		
}
