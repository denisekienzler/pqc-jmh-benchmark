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

// x25519
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator;
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters;

// sntrup
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKeyPairGenerator;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeParameters;

// mlkem
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;

// Other
import org.openjdk.jmh.annotations.*;
import java.security.SecureRandom;
import java.util.concurrent.TimeUnit;

@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Fork(6)

@State(Scope.Thread)
public class KeyGenerationTime {
	
	// Variables
	private SecureRandom r;			// source of randomness for key generators 
			
	@Setup(Level.Iteration) 		//different random value for each iteration
	public void setup() {
		r = new SecureRandom();						
	}
	
	@Benchmark
	public AsymmetricCipherKeyPair x25519() {
		X25519KeyPairGenerator keygen = new X25519KeyPairGenerator();				// construct key pair generator
	        keygen.init(new X25519KeyGenerationParameters(r));					// initialize generator with random value
		return keygen.generateKeyPair();							// generate key pair
	}
	
	@Benchmark
	public AsymmetricCipherKeyPair sntrup761() {
		SNTRUPrimeKeyPairGenerator keygen = new SNTRUPrimeKeyPairGenerator();			// construct key pair generator
		keygen.init(new SNTRUPrimeKeyGenerationParameters(r, SNTRUPrimeParameters.sntrup761));	// initialize generator with random value and key parameters
		return keygen.generateKeyPair();							// generate key pair
	}

	@Benchmark
	public AsymmetricCipherKeyPair sntrup857() {
		SNTRUPrimeKeyPairGenerator keygen = new SNTRUPrimeKeyPairGenerator();
		keygen.init(new SNTRUPrimeKeyGenerationParameters(r, SNTRUPrimeParameters.sntrup857));
		return keygen.generateKeyPair();
	}
		
	@Benchmark
	public AsymmetricCipherKeyPair mlkem768() {
		MLKEMKeyPairGenerator keygen = new MLKEMKeyPairGenerator();
		keygen.init(new MLKEMKeyGenerationParameters(r, MLKEMParameters.ml_kem_768));
		return keygen.generateKeyPair();
	}
	@Benchmark
	public AsymmetricCipherKeyPair mlkem1024() {
		MLKEMKeyPairGenerator keygen = new MLKEMKeyPairGenerator();
		keygen.init(new MLKEMKeyGenerationParameters(r, MLKEMParameters.ml_kem_1024));
		return keygen.generateKeyPair();
	}
}
