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
package tech.pegasys.web3signer.enclave.protocol;

import static tech.pegasys.web3signer.enclave.protocol.Protocol.FORK_VERSION_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.KEY_SETTINGS_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.PUBLIC_KEY_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Protocol.ROOT_SIZE;
import static tech.pegasys.web3signer.enclave.protocol.Ssz.checkSize;

import java.io.IOException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;

/**
 * What the enclave allows one key to sign, sealed with the key. It is an SSZ container of {@code
 * genesis_validators_root} (Bytes32), {@code genesis_fork_version} (Bytes4) and {@code flags}
 * (uint8), 37 bytes. The arrays are copied in and out, so checked settings can't change afterwards.
 *
 * @param genesisValidatorsRoot the only genesis validators root the key signs for
 * @param genesisForkVersion fork version for deposits and builder messages
 * @param flags {@link #ALLOW_VOLUNTARY_EXITS} and {@link #ALLOW_DEPOSITS}
 */
@SuppressWarnings("ArrayRecordComponent")
public record KeySettings(byte[] genesisValidatorsRoot, byte[] genesisForkVersion, int flags) {

  public static final int ALLOW_VOLUNTARY_EXITS = 1;
  public static final int ALLOW_DEPOSITS = 2;

  private static final int KNOWN_FLAGS = ALLOW_VOLUNTARY_EXITS | ALLOW_DEPOSITS;

  public KeySettings {
    genesisValidatorsRoot =
        checkSize(genesisValidatorsRoot, ROOT_SIZE, "genesisValidatorsRoot").clone();
    genesisForkVersion =
        checkSize(genesisForkVersion, FORK_VERSION_SIZE, "genesisForkVersion").clone();
    if ((flags & ~KNOWN_FLAGS) != 0) {
      throw new IllegalArgumentException("Key settings have unknown flags");
    }
  }

  /** The flags follow from the arguments. */
  public static KeySettings of(
      final byte[] genesisValidatorsRoot,
      final byte[] genesisForkVersion,
      final boolean allowVoluntaryExits,
      final boolean allowDeposits) {
    return new KeySettings(
        genesisValidatorsRoot,
        genesisForkVersion,
        (allowVoluntaryExits ? ALLOW_VOLUNTARY_EXITS : 0) | (allowDeposits ? ALLOW_DEPOSITS : 0));
  }

  @Override
  public byte[] genesisValidatorsRoot() {
    return genesisValidatorsRoot.clone();
  }

  @Override
  public byte[] genesisForkVersion() {
    return genesisForkVersion.clone();
  }

  public boolean allowsVoluntaryExits() {
    return (flags & ALLOW_VOLUNTARY_EXITS) != 0;
  }

  public boolean allowsDeposits() {
    return (flags & ALLOW_DEPOSITS) != 0;
  }

  public byte[] encode() {
    return write(Ssz.writeContainer()).toBytes();
  }

  public static KeySettings decode(final byte[] body) throws IOException {
    return Ssz.readContainer(body, "key settings", KeySettings::read);
  }

  /** The GCM additional data: the public key followed by the encoded settings. */
  public byte[] additionalData(final byte[] pubKey) {
    if (pubKey.length != PUBLIC_KEY_SIZE) {
      throw new IllegalArgumentException("Public key must be " + PUBLIC_KEY_SIZE + " bytes");
    }
    final byte[] data = Arrays.copyOf(pubKey, PUBLIC_KEY_SIZE + KEY_SETTINGS_SIZE);
    System.arraycopy(encode(), 0, data, PUBLIC_KEY_SIZE, KEY_SETTINGS_SIZE);
    return data;
  }

  Ssz.Writer write(final Ssz.Writer out) {
    return out.vector(genesisValidatorsRoot, ROOT_SIZE)
        .vector(genesisForkVersion, FORK_VERSION_SIZE)
        .uint8(flags);
  }

  static KeySettings read(final Ssz.Reader in) throws IOException {
    final byte[] root = in.vector(ROOT_SIZE);
    final byte[] forkVersion = in.vector(FORK_VERSION_SIZE);
    final int flags = in.uint8();
    try {
      return new KeySettings(root, forkVersion, flags);
    } catch (final IllegalArgumentException e) {
      throw new IOException("Malformed key settings: " + e.getMessage());
    }
  }

  // by content: the record default compares the arrays by identity
  @Override
  public boolean equals(final Object other) {
    return other instanceof KeySettings that
        && Arrays.equals(genesisValidatorsRoot, that.genesisValidatorsRoot)
        && Arrays.equals(genesisForkVersion, that.genesisForkVersion)
        && flags == that.flags;
  }

  @Override
  public int hashCode() {
    return Objects.hash(
        Arrays.hashCode(genesisValidatorsRoot), Arrays.hashCode(genesisForkVersion), flags);
  }

  @Override
  public String toString() {
    final HexFormat hex = HexFormat.of();
    return "KeySettings[genesisValidatorsRoot=0x"
        + hex.formatHex(genesisValidatorsRoot)
        + ", genesisForkVersion=0x"
        + hex.formatHex(genesisForkVersion)
        + ", flags="
        + flags
        + "]";
  }
}
