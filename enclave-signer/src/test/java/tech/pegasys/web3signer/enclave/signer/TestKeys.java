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
package tech.pegasys.web3signer.enclave.signer;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.enclave.protocol.KeySettings;
import tech.pegasys.web3signer.enclave.protocol.TestKeySettings;
import tech.pegasys.web3signer.enclave.signer.keys.Blst;
import tech.pegasys.web3signer.enclave.signer.keys.KeyTable;
import tech.pegasys.web3signer.enclave.signer.keys.KeyTable.OpenedKey;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;

/** Loads keys straight into a {@link KeyTable}, bypassing provisioning. */
final class TestKeys {
  private static final SecureRandom RANDOM = new SecureRandom();

  private TestKeys() {}

  static List<BLSKeyPair> random(final int count) {
    final List<BLSKeyPair> keys = new ArrayList<>(count);
    for (int i = 0; i < count; i++) {
      keys.add(BLSKeyPair.random(RANDOM));
    }
    return keys;
  }

  static int load(final KeyTable table, final Blst blst, final List<BLSKeyPair> keys) {
    return load(table, blst, keys, TestKeySettings.DEFAULT);
  }

  static int load(
      final KeyTable table,
      final Blst blst,
      final List<BLSKeyPair> keys,
      final KeySettings settings) {
    try (Arena arena = Arena.ofConfined()) {
      final List<OpenedKey> opened = new ArrayList<>(keys.size());
      for (final BLSKeyPair key : keys) {
        final MemorySegment scalar = arena.allocate(Blst.SCALAR_SIZE, 8);
        blst.scalarFromBigEndian(key.getSecretKey().toBytes().toArrayUnsafe(), scalar);
        opened.add(
            new OpenedKey(
                key.getPublicKey().toBytesCompressed().toArrayUnsafe(), scalar, settings));
      }
      return table.addAll(opened);
    } catch (final KeyTable.LimitReachedException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Adds random public keys, each with a zero scalar, and returns them in load order. */
  static List<byte[]> addRandom(final KeyTable table, final int count) {
    final List<byte[]> publicKeys = new ArrayList<>(count);
    try (Arena arena = Arena.ofConfined()) {
      final MemorySegment scalar = arena.allocate(Blst.SCALAR_SIZE, 8);
      final List<OpenedKey> opened = new ArrayList<>(count);
      for (int i = 0; i < count; i++) {
        final byte[] publicKey = new byte[48];
        RANDOM.nextBytes(publicKey);
        publicKeys.add(publicKey);
        opened.add(new OpenedKey(publicKey, scalar, TestKeySettings.DEFAULT));
      }
      table.addAll(opened);
    } catch (final KeyTable.LimitReachedException e) {
      throw new IllegalStateException(e);
    }
    return publicKeys;
  }
}
