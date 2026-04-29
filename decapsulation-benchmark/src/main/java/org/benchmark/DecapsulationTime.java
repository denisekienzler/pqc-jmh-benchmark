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

// sntrup
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKeyPairGenerator;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeParameters;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKEMGenerator;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimeKEMExtractor;
import org.bouncycastle.pqc.crypto.ntruprime.SNTRUPrimePrivateKeyParameters;

// mlkem
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMGenerator;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMExtractor;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMPrivateKeyParameters;

// Other
import org.openjdk.jmh.annotations.*;
import java.security.SecureRandom;
import java.util.concurrent.TimeUnit;

@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Fork(6)

@State(Scope.Thread)
public class DecapsulationTime {
	
	// Variables
	        	
	private SecretWithEncapsulation sntrup761kem;
	private SecretWithEncapsulation sntrup857kem;	
	private SNTRUPrimePrivateKeyParameters sntrup761dk;
	private SNTRUPrimePrivateKeyParameters sntrup857dk;	
	
	private SecretWithEncapsulation mlkem768kem;
	private SecretWithEncapsulation mlkem1024kem;
	private MLKEMPrivateKeyParameters mlkem768dk;
	private MLKEMPrivateKeyParameters mlkem1024dk;	
		
	// Streamlined NTRU Prime
	@Setup(Level.Iteration)	
	public void sntrup761setup() {								// generate key pair and encapsulated secret
		SNTRUPrimeKeyPairGenerator keygen = new SNTRUPrimeKeyPairGenerator();		// construct keypair generator
		keygen.init(new SNTRUPrimeKeyGenerationParameters(new SecureRandom(), SNTRUPrimeParameters.sntrup761));
		AsymmetricCipherKeyPair keypair = keygen.generateKeyPair();			// generate keypair
		SNTRUPrimeKEMGenerator kemgen = new SNTRUPrimeKEMGenerator(new SecureRandom());
		sntrup761dk = (SNTRUPrimePrivateKeyParameters) keypair.getPrivate();		// casting decapsulation key to required subclass type
		sntrup761kem = kemgen.generateEncapsulated(keypair.getPublic());		// generate encapsulated secret
	}

	@Benchmark
	public byte[] sntrup761() {
		SNTRUPrimeKEMExtractor kemextr = new SNTRUPrimeKEMExtractor(sntrup761dk);	// construct KEM extractor with decapsulation key
		return kemextr.extractSecret(sntrup761kem.getEncapsulation());			// extract shared secret
	}
	
	@Setup(Level.Iteration)	
	public void sntrup857setup() {
		SNTRUPrimeKeyPairGenerator keygen = new SNTRUPrimeKeyPairGenerator();
		keygen.init(new SNTRUPrimeKeyGenerationParameters(new SecureRandom(), SNTRUPrimeParameters.sntrup857));
		AsymmetricCipherKeyPair keypair = keygen.generateKeyPair();
		SNTRUPrimeKEMGenerator kemgen = new SNTRUPrimeKEMGenerator(new SecureRandom());
		sntrup857dk = (SNTRUPrimePrivateKeyParameters) keypair.getPrivate();		
		sntrup857kem = kemgen.generateEncapsulated(keypair.getPublic());
	}
		
	@Benchmark
	public byte[] sntrup857() {
		SNTRUPrimeKEMExtractor kemextr = new SNTRUPrimeKEMExtractor(sntrup857dk);
		return kemextr.extractSecret(sntrup857kem.getEncapsulation());		
	}

	// ML-KEM
	@Setup(Level.Iteration)		
	public void mlkem768setup() {
		MLKEMKeyPairGenerator keygen = new MLKEMKeyPairGenerator();
		keygen.init(new MLKEMKeyGenerationParameters(new SecureRandom(), MLKEMParameters.ml_kem_768));
		AsymmetricCipherKeyPair keypair = keygen.generateKeyPair();
		MLKEMGenerator kemgen = new MLKEMGenerator(new SecureRandom());
		mlkem768dk = (MLKEMPrivateKeyParameters) keypair.getPrivate();
		mlkem768kem = kemgen.generateEncapsulated(keypair.getPublic());		
	}

	@Benchmark
	public byte[] mlkem768() {
		MLKEMExtractor kemextr = new MLKEMExtractor(mlkem768dk);
		return kemextr.extractSecret(mlkem768kem.getEncapsulation());
	}
	
	@Setup(Level.Iteration)		
	public void mlkem1024setup() {
		MLKEMKeyPairGenerator keygen = new MLKEMKeyPairGenerator();
		keygen.init(new MLKEMKeyGenerationParameters(new SecureRandom(), MLKEMParameters.ml_kem_1024));
		AsymmetricCipherKeyPair keypair = keygen.generateKeyPair();
		MLKEMGenerator kemgen = new MLKEMGenerator(new SecureRandom());
		mlkem1024dk = (MLKEMPrivateKeyParameters) keypair.getPrivate();
		mlkem1024kem = kemgen.generateEncapsulated(keypair.getPublic());
	}
	
	@Benchmark
	public byte[] mlkem1024() {
		MLKEMExtractor kemextr = new MLKEMExtractor(mlkem1024dk);
		return kemextr.extractSecret(mlkem1024kem.getEncapsulation());
	}
		
}
