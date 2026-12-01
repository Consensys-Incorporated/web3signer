/*
 * Copyright 2026 Consensys Incorporated.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */
package tech.pegasys.web3signer.enclave.signer.keys;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import tech.pegasys.web3signer.enclave.protocol.Protocol;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

/**
 * BLS12-381 through the blst C API (FFM). Proof-of-possession ciphersuite, public keys in G1. The
 * arguments are native segments, scratch segments belong to one thread ({@link Scratch}); only the
 * secret of {@link #scalarFromBigEndian} may be a heap array.
 */
public final class Blst {
  public static final int SCALAR_SIZE = 32;
  public static final int P1_SIZE = 144;
  public static final int P2_SIZE = 288;
  private static final long ALIGNMENT = 8;
  private static final byte[] DST_BYTES =
      "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_".getBytes(StandardCharsets.US_ASCII);

  private final MethodHandle scalarFromBendian;
  private final MethodHandle skCheck;
  private final MethodHandle skToPkInG1;
  private final MethodHandle p1Compress;
  private final MethodHandle hashToG2;
  private final MethodHandle signPkInG1;
  private final MethodHandle p2Compress;
  private final MemorySegment dst;

  public Blst(final Path library) {
    final SymbolLookup lookup = SymbolLookup.libraryLookup(library, Arena.global());
    // critical: a 32-byte limb conversion that calls back into nothing, so it may read the secret
    // straight from the heap array instead of a native copy that would have to be zeroed
    scalarFromBendian =
        bind(
            lookup,
            "blst_scalar_from_bendian",
            FunctionDescriptor.ofVoid(ADDRESS, ADDRESS),
            Linker.Option.critical(true));
    skCheck = bind(lookup, "blst_sk_check", FunctionDescriptor.of(JAVA_BOOLEAN, ADDRESS));
    skToPkInG1 = bind(lookup, "blst_sk_to_pk_in_g1", FunctionDescriptor.ofVoid(ADDRESS, ADDRESS));
    p1Compress = bind(lookup, "blst_p1_compress", FunctionDescriptor.ofVoid(ADDRESS, ADDRESS));
    hashToG2 =
        bind(
            lookup,
            "blst_hash_to_g2",
            FunctionDescriptor.ofVoid(
                ADDRESS, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG, ADDRESS, JAVA_LONG));
    signPkInG1 =
        bind(lookup, "blst_sign_pk_in_g1", FunctionDescriptor.ofVoid(ADDRESS, ADDRESS, ADDRESS));
    p2Compress = bind(lookup, "blst_p2_compress", FunctionDescriptor.ofVoid(ADDRESS, ADDRESS));
    dst = Arena.global().allocate(DST_BYTES.length, ALIGNMENT);
    MemorySegment.copy(DST_BYTES, 0, dst, JAVA_BYTE, 0, DST_BYTES.length);
    requireSize(lookup, "blst_p1_sizeof", P1_SIZE);
    requireSize(lookup, "blst_p2_sizeof", P2_SIZE);
  }

  private static MethodHandle bind(
      final SymbolLookup lookup,
      final String name,
      final FunctionDescriptor descriptor,
      final Linker.Option... options) {
    return Linker.nativeLinker()
        .downcallHandle(
            lookup
                .find(name)
                .orElseThrow(() -> new IllegalStateException("blst symbol missing: " + name)),
            descriptor,
            options);
  }

  /**
   * The scratch buffers have the sizes of the constants above. A library with other struct sizes
   * would have blst write past them, so it is refused here.
   */
  private static void requireSize(
      final SymbolLookup lookup, final String function, final int expected) {
    final MethodHandle sizeof = bind(lookup, function, FunctionDescriptor.of(JAVA_LONG));
    final long actual;
    try {
      actual = (long) sizeof.invokeExact();
    } catch (final Throwable t) {
      throw new IllegalStateException(function + " failed", t);
    }
    if (actual != expected) {
      throw new IllegalStateException(function + " is " + actual + ", not " + expected);
    }
  }

  /** Native scratch memory of one thread. */
  public static final class Scratch {
    final MemorySegment message;
    final MemorySegment hash;
    final MemorySegment signature;
    final MemorySegment compressedSignature;
    final MemorySegment p1;
    final MemorySegment compressedPublicKey;

    public Scratch(final Arena arena) {
      message = arena.allocate(Protocol.SIGNING_ROOT_SIZE, ALIGNMENT);
      hash = arena.allocate(P2_SIZE, ALIGNMENT);
      signature = arena.allocate(P2_SIZE, ALIGNMENT);
      compressedSignature = arena.allocate(Protocol.SIGNATURE_SIZE, ALIGNMENT);
      p1 = arena.allocate(P1_SIZE, ALIGNMENT);
      compressedPublicKey = arena.allocate(Protocol.PUBLIC_KEY_SIZE, ALIGNMENT);
    }
  }

  public static MemorySegment allocateScalar(final Arena arena) {
    return arena.allocate(SCALAR_SIZE, ALIGNMENT);
  }

  /**
   * Converts the 32-byte big-endian {@code secret} into a {@code blst_scalar}. blst reads the array
   * in place, so no copy of the secret is made here.
   */
  public void scalarFromBigEndian(final byte[] secret, final MemorySegment scalar) {
    try {
      scalarFromBendian.invokeExact(scalar, MemorySegment.ofArray(secret).asSlice(0, SCALAR_SIZE));
    } catch (final Throwable t) {
      throw new IllegalStateException("blst_scalar_from_bendian failed", t);
    }
  }

  /** True when the scalar is a valid secret key: not zero and below the group order. */
  public boolean isValidSecretKey(final MemorySegment scalar) {
    try {
      return (boolean) skCheck.invokeExact(scalar);
    } catch (final Throwable t) {
      throw new IllegalStateException("blst_sk_check failed", t);
    }
  }

  /** The 48-byte compressed public key of {@code scalar}. */
  public byte[] publicKey(final Scratch scratch, final MemorySegment scalar) {
    try {
      skToPkInG1.invokeExact(scratch.p1, scalar);
      p1Compress.invokeExact(scratch.compressedPublicKey, scratch.p1);
    } catch (final Throwable t) {
      throw new IllegalStateException("blst public key derivation failed", t);
    }
    return scratch.compressedPublicKey.toArray(JAVA_BYTE);
  }

  /** The 96-byte compressed signature of the 32-byte signing {@code root}. */
  public byte[] sign(final Scratch scratch, final MemorySegment scalar, final byte[] root) {
    MemorySegment.copy(root, 0, scratch.message, JAVA_BYTE, 0, Protocol.SIGNING_ROOT_SIZE);
    try {
      hashToG2.invokeExact(
          scratch.hash,
          scratch.message,
          (long) Protocol.SIGNING_ROOT_SIZE,
          dst,
          (long) DST_BYTES.length,
          MemorySegment.NULL,
          0L);
      signPkInG1.invokeExact(scratch.signature, scratch.hash, scalar);
      p2Compress.invokeExact(scratch.compressedSignature, scratch.signature);
    } catch (final Throwable t) {
      throw new IllegalStateException("blst signing failed", t);
    }
    return scratch.compressedSignature.toArray(JAVA_BYTE);
  }
}
