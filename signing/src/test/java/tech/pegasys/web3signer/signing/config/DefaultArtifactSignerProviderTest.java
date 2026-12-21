/*
 * Copyright 2020 ConsenSys AG.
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
package tech.pegasys.web3signer.signing.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import tech.pegasys.teku.bls.BLSKeyPair;
import tech.pegasys.web3signer.BLSTestUtil;
import tech.pegasys.web3signer.KeystoreUtil;
import tech.pegasys.web3signer.keystorage.common.MappedResults;
import tech.pegasys.web3signer.signing.ArtifactSigner;
import tech.pegasys.web3signer.signing.ArtifactSignerProvider;
import tech.pegasys.web3signer.signing.KeyType;
import tech.pegasys.web3signer.signing.secp256k1.EthPublicKeyUtils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiConsumer;
import java.util.stream.IntStream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.web3j.crypto.ECKeyPair;
import org.web3j.crypto.WalletUtils;
import org.web3j.crypto.exception.CipherException;

class DefaultArtifactSignerProviderTest {

  private static final String PUBLIC_KEY1 =
      "0x989d34725a2bfc3f15105f3f5fc8741f436c25ee1ee4f948e425d6bcb8c56bce6e06c269635b7e985a7ffa639e2409bf";
  private static final String PUBLIC_KEY2 =
      "0xa99a76ed7796f7be22d5b7e85deeb7c5677e88e511e0b337618f8c4eb61349b4bf2d153f649f7b53359fe8b94a38e44c";

  private ArtifactSignerProvider signerProvider;

  @TempDir private Path commitBoostKeystoresPath;

  @TempDir private Path commitBoostPasswordDir;

  @AfterEach
  void cleanup() {
    if (signerProvider != null) {
      signerProvider.close();
    }
  }

  @Test
  void signerReturnedForMatchingIdentifier() {
    final ArtifactSigner mockSigner = mock(ArtifactSigner.class);
    when(mockSigner.getIdentifier()).thenReturn(PUBLIC_KEY1);

    signerProvider =
        new DefaultArtifactSignerProvider(
            () -> MappedResults.newInstance(List.of(mockSigner), 0),
            Optional.empty(),
            Optional.empty());
    assertThatCode(() -> signerProvider.load().get()).doesNotThrowAnyException();

    final Optional<ArtifactSigner> signer = signerProvider.getSigner(PUBLIC_KEY1);
    assertThat(signer).isNotEmpty();
    assertThat(signerProvider.availableIdentifiers()).containsOnly(PUBLIC_KEY1);
  }

  @Test
  void signerProviderOnlyHasSingleEntryIfPassedInListHasMultipleMatchingSigners() {
    final ArtifactSigner mockSigner1 = mock(ArtifactSigner.class);
    when(mockSigner1.getIdentifier()).thenReturn(PUBLIC_KEY1);
    final ArtifactSigner mockSigner2 = mock(ArtifactSigner.class);
    when(mockSigner2.getIdentifier()).thenReturn(PUBLIC_KEY1);

    signerProvider =
        new DefaultArtifactSignerProvider(
            () -> MappedResults.newInstance(List.of(mockSigner1, mockSigner2), 0),
            Optional.empty(),
            Optional.empty());
    assertThatCode(() -> signerProvider.load().get()).doesNotThrowAnyException();

    assertThat(signerProvider.availableIdentifiers()).hasSize(1);
    assertThat(signerProvider.availableIdentifiers()).containsOnly(PUBLIC_KEY1);
  }

  @Test
  void signerProviderCanMapInTwoSigners() {
    final ArtifactSigner mockSigner1 = mock(ArtifactSigner.class);
    when(mockSigner1.getIdentifier()).thenReturn(PUBLIC_KEY1);
    final ArtifactSigner mockSigner2 = mock(ArtifactSigner.class);
    when(mockSigner2.getIdentifier()).thenReturn(PUBLIC_KEY2);

    signerProvider =
        new DefaultArtifactSignerProvider(
            () -> MappedResults.newInstance(List.of(mockSigner1, mockSigner2), 0),
            Optional.empty(),
            Optional.empty());
    assertThatCode(() -> signerProvider.load().get()).doesNotThrowAnyException();
    assertThat(signerProvider.availableIdentifiers()).hasSize(2);
    assertThat(signerProvider.availableIdentifiers()).containsOnly(PUBLIC_KEY1, PUBLIC_KEY2);
  }

  @Test
  void proxySignersAreLoadedCorrectly() throws IOException {

    // create random proxy signers
    final KeystoresParameters commitBoostParameters =
        new TestCommitBoostParameters(commitBoostKeystoresPath, commitBoostPasswordDir);

    // create random BLS key pairs as proxy keys for public key1 and public key2
    final List<BLSKeyPair> key1ProxyKeyPairs = randomBLSV4Keystores(PUBLIC_KEY1);
    final List<BLSKeyPair> key2ProxyKeyPairs = randomBLSV4Keystores(PUBLIC_KEY2);

    // create random secp key pairs as proxy keys for public key1 and public key2
    final List<ECKeyPair> key1SecpKeyPairs = randomSecpV3Keystores(PUBLIC_KEY1);
    final List<ECKeyPair> key2SecpKeyPairs = randomSecpV3Keystores(PUBLIC_KEY2);

    // set up mock signers
    final ArtifactSigner mockSigner1 = mock(ArtifactSigner.class);
    when(mockSigner1.getIdentifier()).thenReturn(PUBLIC_KEY1);
    when(mockSigner1.signsAnyMessage()).thenReturn(true);
    final ArtifactSigner mockSigner2 = mock(ArtifactSigner.class);
    when(mockSigner2.getIdentifier()).thenReturn(PUBLIC_KEY2);
    when(mockSigner2.signsAnyMessage()).thenReturn(true);

    signerProvider =
        new DefaultArtifactSignerProvider(
            () -> MappedResults.newInstance(List.of(mockSigner1, mockSigner2), 0),
            Optional.empty(),
            Optional.of(commitBoostParameters));

    // methods under test
    assertThatCode(() -> signerProvider.load().get()).doesNotThrowAnyException();

    // assert that the proxy keys are loaded correctly
    final Map<KeyType, Set<String>> key1ProxyPublicKeys =
        signerProvider.getProxyIdentifiers(PUBLIC_KEY1);

    assertThat(key1ProxyPublicKeys.get(KeyType.BLS))
        .containsExactlyInAnyOrder(getPublicKeysArray(key1ProxyKeyPairs));
    // proxy public keys are compressed
    assertThat(key1ProxyPublicKeys.get(KeyType.SECP256K1))
        .containsExactlyInAnyOrder(getCompressedSECPPublicKeysArray(key1SecpKeyPairs));

    final Map<KeyType, Set<String>> key2ProxyPublicKeys =
        signerProvider.getProxyIdentifiers(PUBLIC_KEY2);

    assertThat(key2ProxyPublicKeys.get(KeyType.BLS))
        .containsExactlyInAnyOrder(getPublicKeysArray(key2ProxyKeyPairs));
    assertThat(key2ProxyPublicKeys.get(KeyType.SECP256K1))
        .containsExactlyInAnyOrder(getCompressedSECPPublicKeysArray(key2SecpKeyPairs));
  }

  @Test
  void proxySignersAreNotLoadedForSignerThatSignsOnlyTypedMessages() throws IOException {
    final KeystoresParameters commitBoostParameters =
        new TestCommitBoostParameters(commitBoostKeystoresPath, commitBoostPasswordDir);

    // BLS proxy keys are seeded by index, so only the enclave key gets them
    final List<ECKeyPair> key1SecpKeyPairs = randomSecpV3Keystores(PUBLIC_KEY1);
    final List<BLSKeyPair> key2ProxyKeyPairs = randomBLSV4Keystores(PUBLIC_KEY2);
    final List<ECKeyPair> key2SecpKeyPairs = randomSecpV3Keystores(PUBLIC_KEY2);

    final ArtifactSigner fileSigner = mock(ArtifactSigner.class);
    when(fileSigner.getIdentifier()).thenReturn(PUBLIC_KEY1);
    when(fileSigner.signsAnyMessage()).thenReturn(true);
    final ArtifactSigner enclaveSigner = mock(ArtifactSigner.class);
    when(enclaveSigner.getIdentifier()).thenReturn(PUBLIC_KEY2);
    when(enclaveSigner.signsAnyMessage()).thenReturn(false);

    signerProvider =
        new DefaultArtifactSignerProvider(
            () -> MappedResults.newInstance(List.of(fileSigner, enclaveSigner), 0),
            Optional.empty(),
            Optional.of(commitBoostParameters));

    assertThatCode(() -> signerProvider.load().get()).doesNotThrowAnyException();

    final Map<KeyType, Set<String>> key1ProxyPublicKeys =
        signerProvider.getProxyIdentifiers(PUBLIC_KEY1);
    assertThat(key1ProxyPublicKeys.get(KeyType.SECP256K1))
        .containsExactlyInAnyOrder(getCompressedSECPPublicKeysArray(key1SecpKeyPairs));

    assertThat(signerProvider.getProxyIdentifiers(PUBLIC_KEY2)).isEmpty();
    for (final String proxyPubKey : getPublicKeysArray(key2ProxyKeyPairs)) {
      assertThat(signerProvider.getProxySigner(proxyPubKey)).isEmpty();
    }
    for (final String proxyPubKey : getCompressedSECPPublicKeysArray(key2SecpKeyPairs)) {
      assertThat(signerProvider.getProxySigner(proxyPubKey)).isEmpty();
    }
  }

  @Test
  void emptyProxySignersAreLoadedSuccessfully() {
    // enable commit boost without existing proxy keys
    final KeystoresParameters commitBoostParameters =
        new TestCommitBoostParameters(commitBoostKeystoresPath, commitBoostPasswordDir);

    // set up mock signers
    final ArtifactSigner mockSigner1 = mock(ArtifactSigner.class);
    when(mockSigner1.getIdentifier()).thenReturn(PUBLIC_KEY1);
    final ArtifactSigner mockSigner2 = mock(ArtifactSigner.class);
    when(mockSigner2.getIdentifier()).thenReturn(PUBLIC_KEY2);

    signerProvider =
        new DefaultArtifactSignerProvider(
            () -> MappedResults.newInstance(List.of(mockSigner1, mockSigner2), 0),
            Optional.empty(),
            Optional.of(commitBoostParameters));

    // methods under test
    assertThatCode(() -> signerProvider.load().get()).doesNotThrowAnyException();

    for (String identifier : List.of(PUBLIC_KEY1, PUBLIC_KEY2)) {
      final Map<KeyType, Set<String>> keyProxyPublicKeys =
          signerProvider.getProxyIdentifiers(identifier);
      assertThat(keyProxyPublicKeys).isEmpty();
    }
  }

  @Test
  void callbackReceivesOnlyAddedKeysOnFirstLoad() throws Exception {
    final ArtifactSigner mockSigner1 = mock(ArtifactSigner.class);
    when(mockSigner1.getIdentifier()).thenReturn(PUBLIC_KEY1);
    final ArtifactSigner mockSigner2 = mock(ArtifactSigner.class);
    when(mockSigner2.getIdentifier()).thenReturn(PUBLIC_KEY2);

    final AtomicReference<Set<String>> capturedAdded = new AtomicReference<>();
    final AtomicReference<Set<String>> capturedRemoved = new AtomicReference<>();
    final BiConsumer<Set<String>, Set<String>> callback =
        (added, removed) -> {
          capturedAdded.set(added);
          capturedRemoved.set(removed);
        };

    signerProvider =
        new DefaultArtifactSignerProvider(
            () -> MappedResults.newInstance(List.of(mockSigner1, mockSigner2), 0),
            Optional.of(callback),
            Optional.empty());
    signerProvider.load().get();

    assertThat(capturedAdded.get()).containsExactlyInAnyOrder(PUBLIC_KEY1, PUBLIC_KEY2);
    assertThat(capturedRemoved.get()).isEmpty();
  }

  @Test
  void callbackReceivesDeltaOnReload() throws Exception {
    final ArtifactSigner mockSigner1 = mock(ArtifactSigner.class);
    when(mockSigner1.getIdentifier()).thenReturn(PUBLIC_KEY1);
    final ArtifactSigner mockSigner2 = mock(ArtifactSigner.class);
    when(mockSigner2.getIdentifier()).thenReturn(PUBLIC_KEY2);

    final String publicKey3 =
        "0xb53d21a4cfd562c469cc81514d4ce5a6b577d8403d32a394dc265dd190b47fa9f829ffd7847571dd1164a4328cb4a738";

    final ArtifactSigner mockSigner3 = mock(ArtifactSigner.class);
    when(mockSigner3.getIdentifier()).thenReturn(publicKey3);

    final List<Set<String>> addedCaptures = new ArrayList<>();
    final List<Set<String>> removedCaptures = new ArrayList<>();
    final BiConsumer<Set<String>, Set<String>> callback =
        (added, removed) -> {
          addedCaptures.add(Set.copyOf(added));
          removedCaptures.add(Set.copyOf(removed));
        };

    // First load with keys 1 and 2
    final AtomicReference<List<ArtifactSigner>> signersRef =
        new AtomicReference<>(List.of(mockSigner1, mockSigner2));
    signerProvider =
        new DefaultArtifactSignerProvider(
            () -> MappedResults.newInstance(signersRef.get(), 0),
            Optional.of(callback),
            Optional.empty());
    signerProvider.load().get();

    // Reload with keys 2 and 3 (key1 removed, key3 added)
    signersRef.set(List.of(mockSigner2, mockSigner3));
    signerProvider.load().get();

    // First load: all keys are added
    assertThat(addedCaptures.get(0)).containsExactlyInAnyOrder(PUBLIC_KEY1, PUBLIC_KEY2);
    assertThat(removedCaptures.get(0)).isEmpty();

    // Second load: delta only
    assertThat(addedCaptures.get(1)).containsExactly(publicKey3);
    assertThat(removedCaptures.get(1)).containsExactly(PUBLIC_KEY1);
  }

  @Test
  void callbackReceivesEmptyDeltaWhenKeysUnchanged() throws Exception {
    final ArtifactSigner mockSigner1 = mock(ArtifactSigner.class);
    when(mockSigner1.getIdentifier()).thenReturn(PUBLIC_KEY1);

    final List<Set<String>> addedCaptures = new ArrayList<>();
    final List<Set<String>> removedCaptures = new ArrayList<>();
    final BiConsumer<Set<String>, Set<String>> callback =
        (added, removed) -> {
          addedCaptures.add(Set.copyOf(added));
          removedCaptures.add(Set.copyOf(removed));
        };

    signerProvider =
        new DefaultArtifactSignerProvider(
            () -> MappedResults.newInstance(List.of(mockSigner1), 0),
            Optional.of(callback),
            Optional.empty());
    signerProvider.load().get();
    signerProvider.load().get();

    // Second load: no changes
    assertThat(addedCaptures.get(1)).isEmpty();
    assertThat(removedCaptures.get(1)).isEmpty();
  }

  @Test
  void callbackReceivesAllKeysAsRemovedWhenReloadedWithEmpty() throws Exception {
    final ArtifactSigner mockSigner1 = mock(ArtifactSigner.class);
    when(mockSigner1.getIdentifier()).thenReturn(PUBLIC_KEY1);
    final ArtifactSigner mockSigner2 = mock(ArtifactSigner.class);
    when(mockSigner2.getIdentifier()).thenReturn(PUBLIC_KEY2);

    final List<Set<String>> addedCaptures = new ArrayList<>();
    final List<Set<String>> removedCaptures = new ArrayList<>();
    final BiConsumer<Set<String>, Set<String>> callback =
        (added, removed) -> {
          addedCaptures.add(Set.copyOf(added));
          removedCaptures.add(Set.copyOf(removed));
        };

    final AtomicReference<List<ArtifactSigner>> signersRef =
        new AtomicReference<>(List.of(mockSigner1, mockSigner2));
    signerProvider =
        new DefaultArtifactSignerProvider(
            () -> MappedResults.newInstance(signersRef.get(), 0),
            Optional.of(callback),
            Optional.empty());
    signerProvider.load().get();

    // Reload with no keys
    signersRef.set(List.of());
    signerProvider.load().get();

    // Second load: all removed
    assertThat(addedCaptures.get(1)).isEmpty();
    assertThat(removedCaptures.get(1)).containsExactlyInAnyOrder(PUBLIC_KEY1, PUBLIC_KEY2);
  }

  @Test
  void keysOfAFailedCallbackAreGivenToItAgainAtTheNextLoad() throws Exception {
    final ArtifactSigner mockSigner1 = mock(ArtifactSigner.class);
    when(mockSigner1.getIdentifier()).thenReturn(PUBLIC_KEY1);
    final ArtifactSigner mockSigner2 = mock(ArtifactSigner.class);
    when(mockSigner2.getIdentifier()).thenReturn(PUBLIC_KEY2);

    final List<Set<String>> addedCaptures = new ArrayList<>();
    final List<Set<String>> removedCaptures = new ArrayList<>();
    final AtomicBoolean failNext = new AtomicBoolean();
    final BiConsumer<Set<String>, Set<String>> callback =
        (added, removed) -> {
          addedCaptures.add(Set.copyOf(added));
          removedCaptures.add(Set.copyOf(removed));
          if (failNext.getAndSet(false)) {
            throw new IllegalStateException("slashing protection database unavailable");
          }
        };

    final AtomicReference<List<ArtifactSigner>> signersRef =
        new AtomicReference<>(List.of(mockSigner1));
    signerProvider =
        new DefaultArtifactSignerProvider(
            () -> MappedResults.newInstance(signersRef.get(), 0),
            Optional.of(callback),
            Optional.empty());
    signerProvider.load().get();

    signersRef.set(List.of(mockSigner2));
    failNext.set(true);
    assertThatThrownBy(() -> signerProvider.load().get())
        .isInstanceOf(ExecutionException.class)
        .hasRootCauseMessage("slashing protection database unavailable");
    // the new signers are available all the same
    assertThat(signerProvider.availableIdentifiers()).containsExactly(PUBLIC_KEY2);

    signerProvider.load().get();
    assertThat(addedCaptures.get(2)).containsExactly(PUBLIC_KEY2);
    assertThat(removedCaptures.get(2)).containsExactly(PUBLIC_KEY1);

    signerProvider.load().get();
    assertThat(addedCaptures.get(3)).isEmpty();
    assertThat(removedCaptures.get(3)).isEmpty();
  }

  @Test
  void addedKeysOfFailedCallbacksAreGivenAsRemovedOnceGone() throws Exception {
    final String publicKey3 = "0x" + "ab".repeat(48);
    final ArtifactSigner mockSigner1 = mock(ArtifactSigner.class);
    when(mockSigner1.getIdentifier()).thenReturn(PUBLIC_KEY1);
    final ArtifactSigner mockSigner2 = mock(ArtifactSigner.class);
    when(mockSigner2.getIdentifier()).thenReturn(PUBLIC_KEY2);
    final ArtifactSigner mockSigner3 = mock(ArtifactSigner.class);
    when(mockSigner3.getIdentifier()).thenReturn(publicKey3);

    final List<Set<String>> addedCaptures = new ArrayList<>();
    final List<Set<String>> removedCaptures = new ArrayList<>();
    final AtomicBoolean fail = new AtomicBoolean();
    final BiConsumer<Set<String>, Set<String>> callback =
        (added, removed) -> {
          addedCaptures.add(Set.copyOf(added));
          removedCaptures.add(Set.copyOf(removed));
          if (fail.get()) {
            throw new IllegalStateException("slashing protection database unavailable");
          }
        };

    final AtomicReference<List<ArtifactSigner>> signersRef =
        new AtomicReference<>(List.of(mockSigner1));
    signerProvider =
        new DefaultArtifactSignerProvider(
            () -> MappedResults.newInstance(signersRef.get(), 0),
            Optional.of(callback),
            Optional.empty());
    signerProvider.load().get();

    // the callback may register the added key before it fails, twice in a row
    fail.set(true);
    signersRef.set(List.of(mockSigner2));
    assertThatThrownBy(() -> signerProvider.load().get()).isInstanceOf(ExecutionException.class);
    signersRef.set(List.of(mockSigner3));
    assertThatThrownBy(() -> signerProvider.load().get()).isInstanceOf(ExecutionException.class);

    fail.set(false);
    signersRef.set(List.of(mockSigner1));
    signerProvider.load().get();
    assertThat(addedCaptures.get(3)).isEmpty();
    assertThat(removedCaptures.get(3)).containsExactlyInAnyOrder(PUBLIC_KEY2, publicKey3);

    signerProvider.load().get();
    assertThat(addedCaptures.get(4)).isEmpty();
    assertThat(removedCaptures.get(4)).isEmpty();
  }

  private List<BLSKeyPair> randomBLSV4Keystores(final String identifier) throws IOException {
    final Path v4Dir =
        Files.createDirectories(
            commitBoostKeystoresPath.resolve(identifier).resolve(KeyType.BLS.name()));

    return IntStream.range(0, 4)
        .mapToObj(
            i -> {
              final BLSKeyPair blsKeyPair = BLSTestUtil.randomKeyPair(i);
              KeystoreUtil.createKeystoreFile(blsKeyPair, v4Dir, "password");
              return blsKeyPair;
            })
        .toList();
  }

  private List<ECKeyPair> randomSecpV3Keystores(final String identifier) throws IOException {
    final Path v3Dir =
        Files.createDirectories(
            commitBoostKeystoresPath.resolve(identifier).resolve(KeyType.SECP256K1.name()));
    return IntStream.range(0, 4)
        .mapToObj(
            i -> {
              try {
                final KeyPair secp256k1KeyPair = EthPublicKeyUtils.generateK256KeyPair();
                final ECKeyPair ecKeyPair = ECKeyPair.create(secp256k1KeyPair);

                WalletUtils.generateWalletFile("password", ecKeyPair, v3Dir.toFile(), false);
                return ecKeyPair;
              } catch (final CipherException | IOException e) {
                throw new RuntimeException(e);
              }
            })
        .toList();
  }

  private static String[] getPublicKeysArray(final List<BLSKeyPair> blsKeyPairs) {
    return blsKeyPairs.stream()
        .map(keyPair -> keyPair.getPublicKey().toString())
        .toList()
        .toArray(String[]::new);
  }

  private static String[] getCompressedSECPPublicKeysArray(final List<ECKeyPair> ecKeyPairs) {
    // compressed public keys
    return ecKeyPairs.stream()
        .map(
            keyPair ->
                EthPublicKeyUtils.toHexStringCompressed(
                    EthPublicKeyUtils.web3JPublicKeyToECPublicKey(keyPair.getPublicKey())))
        .toList()
        .toArray(String[]::new);
  }
}
