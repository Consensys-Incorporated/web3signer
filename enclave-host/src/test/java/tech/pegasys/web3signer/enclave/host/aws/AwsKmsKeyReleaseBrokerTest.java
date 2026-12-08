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
package tech.pegasys.web3signer.enclave.host.aws;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import tech.pegasys.web3signer.enclave.host.EnclaveHostException;
import tech.pegasys.web3signer.enclave.host.KeyBundle;
import tech.pegasys.web3signer.enclave.host.KeyReleaseBroker;
import tech.pegasys.web3signer.enclave.protocol.Messages.Evidence;
import tech.pegasys.web3signer.enclave.protocol.Protocol;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.awscore.exception.AwsErrorDetails;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.core.interceptor.Context;
import software.amazon.awssdk.core.interceptor.ExecutionAttributes;
import software.amazon.awssdk.core.interceptor.ExecutionInterceptor;
import software.amazon.awssdk.http.AbortableInputStream;
import software.amazon.awssdk.http.ExecutableHttpRequest;
import software.amazon.awssdk.http.HttpExecuteRequest;
import software.amazon.awssdk.http.HttpExecuteResponse;
import software.amazon.awssdk.http.SdkHttpClient;
import software.amazon.awssdk.http.SdkHttpResponse;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.CreateGrantRequest;
import software.amazon.awssdk.services.kms.model.DataKeySpec;
import software.amazon.awssdk.services.kms.model.DecryptRequest;
import software.amazon.awssdk.services.kms.model.DecryptResponse;
import software.amazon.awssdk.services.kms.model.DryRunOperationException;
import software.amazon.awssdk.services.kms.model.GenerateDataKeyRequest;
import software.amazon.awssdk.services.kms.model.GenerateDataKeyResponse;
import software.amazon.awssdk.services.kms.model.GrantConstraints;
import software.amazon.awssdk.services.kms.model.GrantOperation;
import software.amazon.awssdk.services.kms.model.KeyEncryptionMechanism;
import software.amazon.awssdk.services.kms.model.KmsException;
import software.amazon.awssdk.services.kms.model.ReEncryptRequest;
import software.amazon.awssdk.services.sts.StsClient;
import software.amazon.awssdk.services.sts.model.GetCallerIdentityResponse;
import software.amazon.awssdk.services.sts.model.StsException;

class AwsKmsKeyReleaseBrokerTest {
  private static final String KEY_ARN = "arn:aws:kms:us-east-1:111122223333:key/test";
  private static final Map<String, String> CONTEXT =
      Map.of("purpose", "web3signer-enclave-bls-keys");
  private static final KeyBundle.Dek DEK =
      new KeyBundle.Dek(KeyBundle.Provider.AWS_KMS, KEY_ARN, CONTEXT, new byte[] {1, 2, 3});

  private static final String SESSION_ARN =
      "arn:aws:sts::111122223333:assumed-role/signer-host/i-0abc";
  private static final String ROLE_ARN = "arn:aws:iam::111122223333:role/signer-host";
  private static final String ROOT_ARN = "arn:aws:iam::111122223333:root";

  private final KmsClient kms = mock(KmsClient.class);
  private final StsClient sts = mock(StsClient.class);
  private final AwsKmsKeyReleaseBroker broker = new AwsKmsKeyReleaseBroker(kms, sts, "alias/test");

  @BeforeEach
  void callerIsAnAssumedRole() {
    callerIs(SESSION_ARN);
  }

  private void callerIs(final String arn) {
    when(sts.getCallerIdentity())
        .thenReturn(
            GetCallerIdentityResponse.builder().arn(arn).account(arn.split(":", 6)[4]).build());
  }

  private List<String> grantees() {
    final ArgumentCaptor<CreateGrantRequest> grants =
        ArgumentCaptor.forClass(CreateGrantRequest.class);
    verify(kms, atLeastOnce()).createGrant(grants.capture());
    return grants.getAllValues().stream()
        .map(CreateGrantRequest::granteePrincipal)
        .distinct()
        .toList();
  }

  private static Evidence evidence(final byte[] document) {
    return new Evidence(Protocol.EVIDENCE_AWS_NITRO, new byte[] {9, 9}, document);
  }

  private static byte[] filled32() {
    final byte[] bytes = new byte[32];
    Arrays.fill(bytes, (byte) 5);
    return bytes;
  }

  private static KmsException kmsError(final String code) {
    return (KmsException)
        KmsException.builder()
            .statusCode(400)
            .awsErrorDetails(AwsErrorDetails.builder().errorCode(code).errorMessage(code).build())
            .build();
  }

  private void denyAllDryRuns() {
    when(kms.decrypt(any(DecryptRequest.class))).thenThrow(kmsError("AccessDeniedException"));
    when(kms.reEncrypt(any(ReEncryptRequest.class))).thenThrow(kmsError("AccessDeniedException"));
    when(kms.createGrant(any(CreateGrantRequest.class)))
        .thenThrow(kmsError("AccessDeniedException"));
  }

  @Test
  void newDataKeyAsksForAnAes256KeyWithTheEncryptionContext() {
    when(kms.generateDataKey(any(GenerateDataKeyRequest.class)))
        .thenReturn(
            GenerateDataKeyResponse.builder()
                .keyId(KEY_ARN)
                .plaintext(SdkBytes.fromByteArray(filled32()))
                .ciphertextBlob(SdkBytes.fromByteArray(new byte[] {9, 9}))
                .build());
    try (KeyReleaseBroker.DataKey dataKey = broker.newDataKey()) {
      assertThat(dataKey.plaintext()).isEqualTo(filled32());
      assertThat(dataKey.dek().provider()).isEqualTo(KeyBundle.Provider.AWS_KMS);
      assertThat(dataKey.dek().keyId()).isEqualTo(KEY_ARN);
      assertThat(dataKey.dek().wrapped()).containsExactly(9, 9);
      assertThat(dataKey.dek().encryptionContext()).isEqualTo(CONTEXT);
    }
    final ArgumentCaptor<GenerateDataKeyRequest> request =
        ArgumentCaptor.forClass(GenerateDataKeyRequest.class);
    verify(kms).generateDataKey(request.capture());
    assertThat(request.getValue().keyId()).isEqualTo("alias/test");
    assertThat(request.getValue().keySpec()).isEqualTo(DataKeySpec.AES_256);
    assertThat(request.getValue().encryptionContext()).isEqualTo(CONTEXT);
  }

  @Test
  void newDataKeyRefusesAKeyOfTheWrongSize() {
    final byte[] shortKey = new byte[16];
    Arrays.fill(shortKey, (byte) 5);
    final SdkBytes plaintext = SdkBytes.fromByteArray(shortKey);
    when(kms.generateDataKey(any(GenerateDataKeyRequest.class)))
        .thenReturn(
            GenerateDataKeyResponse.builder()
                .keyId(KEY_ARN)
                .plaintext(plaintext)
                .ciphertextBlob(SdkBytes.fromByteArray(new byte[] {9}))
                .build());
    assertThatThrownBy(broker::newDataKey)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("KMS returned a data key of 16 bytes");
    assertThat(plaintext.asByteArrayUnsafe()).containsOnly(0);
  }

  @Test
  void newDataKeyRefusesAMultiRegionKeyByTheArnKmsReturns() {
    // the broker was given a key id that does not show it, as an alias would not
    final String multiRegion =
        "arn:aws:kms:us-east-1:111122223333:key/mrk-1234abcd12ab34cd56ef1234567890ab";
    final SdkBytes plaintext = SdkBytes.fromByteArray(filled32());
    when(kms.generateDataKey(any(GenerateDataKeyRequest.class)))
        .thenReturn(
            GenerateDataKeyResponse.builder()
                .keyId(multiRegion)
                .plaintext(plaintext)
                .ciphertextBlob(SdkBytes.fromByteArray(new byte[] {9}))
                .build());
    assertThatThrownBy(broker::newDataKey)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage(
            "KMS key "
                + multiRegion
                + " is a multi-Region key, and its replicas have key policies the key policy"
                + " check of provisioning can't see; seal with a single-Region key");
    assertThat(plaintext.asByteArrayUnsafe()).containsOnly(0);
  }

  @Test
  void newDataKeyWipesThePlaintextWhenTheResponseIsIncomplete() {
    final SdkBytes plaintext = SdkBytes.fromByteArray(filled32());
    when(kms.generateDataKey(any(GenerateDataKeyRequest.class)))
        .thenReturn(
            GenerateDataKeyResponse.builder()
                .plaintext(plaintext)
                .ciphertextBlob(SdkBytes.fromByteArray(new byte[] {9}))
                .build());
    assertThatThrownBy(broker::newDataKey).isInstanceOf(RuntimeException.class);
    assertThat(plaintext.asByteArrayUnsafe()).containsOnly(0);
  }

  @Test
  void newDataKeyNeedsAKeyId() {
    final AwsKmsKeyReleaseBroker releaseOnly = new AwsKmsKeyReleaseBroker(kms, sts, null);
    assertThatThrownBy(releaseOnly::newDataKey)
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("A KMS key id is required to create a data key");
    verifyNoInteractions(kms);
  }

  @Test
  void closingTheDataKeyWipesTheKmsResponse() {
    final SdkBytes plaintext = SdkBytes.fromByteArray(filled32());
    when(kms.generateDataKey(any(GenerateDataKeyRequest.class)))
        .thenReturn(
            GenerateDataKeyResponse.builder()
                .keyId(KEY_ARN)
                .plaintext(plaintext)
                .ciphertextBlob(SdkBytes.fromByteArray(new byte[] {9}))
                .build());
    broker.newDataKey().close();
    assertThat(plaintext.asByteArrayUnsafe()).containsOnly(0);
  }

  @Test
  void closingTheDataKeyWipesTheArrayTheSdkParsed() {
    final List<GenerateDataKeyResponse> parsed = new ArrayList<>();
    final Base64.Encoder base64 = Base64.getEncoder();
    final String body =
        "{\"KeyId\":\""
            + KEY_ARN
            + "\",\"Plaintext\":\""
            + base64.encodeToString(filled32())
            + "\",\"CiphertextBlob\":\""
            + base64.encodeToString(new byte[] {9})
            + "\"}";
    final KmsClient sdk =
        KmsClient.builder()
            .region(Region.US_EAST_1)
            .credentialsProvider(
                StaticCredentialsProvider.create(AwsBasicCredentials.create("id", "secret")))
            .httpClient(answering(body))
            .overrideConfiguration(
                c ->
                    c.addExecutionInterceptor(
                        new ExecutionInterceptor() {
                          @Override
                          public void afterUnmarshalling(
                              final Context.AfterUnmarshalling context,
                              final ExecutionAttributes attributes) {
                            parsed.add((GenerateDataKeyResponse) context.response());
                          }
                        }))
            .build();
    try (AwsKmsKeyReleaseBroker viaSdk = new AwsKmsKeyReleaseBroker(sdk, sts, "alias/test")) {
      try (KeyReleaseBroker.DataKey dataKey = viaSdk.newDataKey()) {
        assertThat(dataKey.plaintext()).isEqualTo(filled32());
      }
    }
    assertThat(parsed).hasSize(1);
    assertThat(parsed.getFirst().plaintext().asByteArrayUnsafe()).containsOnly(0);
  }

  /** Answers every request with {@code body}, so that the SDK parses a real response. */
  private static SdkHttpClient answering(final String body) {
    return new SdkHttpClient() {
      @Override
      public ExecutableHttpRequest prepareRequest(final HttpExecuteRequest request) {
        return new ExecutableHttpRequest() {
          @Override
          public HttpExecuteResponse call() {
            return HttpExecuteResponse.builder()
                .response(
                    SdkHttpResponse.builder()
                        .statusCode(200)
                        .putHeader("Content-Type", "application/x-amz-json-1.1")
                        .build())
                .responseBody(
                    AbortableInputStream.create(
                        new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8))))
                .build();
          }

          @Override
          public void abort() {}
        };
      }

      @Override
      public void close() {}
    };
  }

  @Test
  void releaseSendsTheAttestationDocumentAsRecipient() {
    when(kms.decrypt(any(DecryptRequest.class)))
        .thenReturn(
            DecryptResponse.builder()
                .keyId(KEY_ARN)
                .ciphertextForRecipient(SdkBytes.fromByteArray(new byte[] {0x30, (byte) 0x80}))
                .build());
    assertThat(broker.release(DEK, attested(), NONCE, ENCLAVE_KEY)).containsExactly(0x30, 0x80);
    final ArgumentCaptor<DecryptRequest> request = ArgumentCaptor.forClass(DecryptRequest.class);
    verify(kms).decrypt(request.capture());
    final DecryptRequest sent = request.getValue();
    assertThat(sent.ciphertextBlob().asByteArray()).containsExactly(1, 2, 3);
    assertThat(sent.encryptionContext()).isEqualTo(CONTEXT);
    assertThat(sent.keyId()).isEqualTo(KEY_ARN);
    assertThat(sent.recipient().attestationDocument().asByteArray())
        .isEqualTo(attested().evidence());
    assertThat(sent.recipient().keyEncryptionAlgorithm())
        .isEqualTo(KeyEncryptionMechanism.RSAES_OAEP_SHA_256);
    assertThat(sent.dryRun()).isNull();
  }

  @Test
  void releaseAcceptsAnEmptyPlaintextBesideTheCiphertextForRecipient() {
    when(kms.decrypt(any(DecryptRequest.class)))
        .thenReturn(
            DecryptResponse.builder()
                .plaintext(SdkBytes.fromByteArray(new byte[0]))
                .ciphertextForRecipient(SdkBytes.fromByteArray(new byte[] {0x30}))
                .build());
    assertThat(broker.release(DEK, attested(), NONCE, ENCLAVE_KEY)).containsExactly(0x30);
  }

  @Test
  void releaseFailsWhenKmsReturnsAPlaintext() {
    final SdkBytes plaintext = SdkBytes.fromByteArray(filled32());
    when(kms.decrypt(any(DecryptRequest.class)))
        .thenReturn(
            DecryptResponse.builder()
                .plaintext(plaintext)
                .ciphertextForRecipient(SdkBytes.fromByteArray(new byte[] {0x30}))
                .build());
    assertThatThrownBy(() -> broker.release(DEK, attested(), NONCE, ENCLAVE_KEY))
        .isInstanceOf(IllegalStateException.class)
        .hasMessage(
            "KMS returned the data key in plaintext although a recipient was given; aborting");
    assertThat(plaintext.asByteArrayUnsafe()).containsOnly(0);
  }

  @ParameterizedTest
  @NullAndEmptySource
  void releaseFailsWhenKmsReturnsNoCiphertextForRecipient(final byte[] ciphertext) {
    when(kms.decrypt(any(DecryptRequest.class)))
        .thenReturn(
            DecryptResponse.builder()
                .keyId(KEY_ARN)
                .ciphertextForRecipient(
                    ciphertext == null ? null : SdkBytes.fromByteArray(ciphertext))
                .build());
    assertThatThrownBy(() -> broker.release(DEK, attested(), NONCE, ENCLAVE_KEY))
        .isInstanceOf(IllegalStateException.class)
        .hasMessage("KMS returned no CiphertextForRecipient");
  }

  @Test
  void releaseExplainsAnAccessDeniedAndKeepsTheKmsMessage() {
    final KmsException denied = kmsError("AccessDeniedException");
    when(kms.decrypt(any(DecryptRequest.class))).thenThrow(denied);
    assertThatThrownBy(() -> broker.release(DEK, attested(), NONCE, ENCLAVE_KEY))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("KMS refused to release the data key to the enclave")
        .hasMessageContaining("--debug-mode")
        .hasMessageContaining("PCR0")
        .hasMessageContaining("names this instance's role")
        .hasMessageContaining("KMS said: " + denied.getMessage())
        .hasCause(denied);
  }

  @Test
  void releasePassesOtherKmsErrorsThrough() {
    final KmsException notFound = kmsError("NotFoundException");
    when(kms.decrypt(any(DecryptRequest.class))).thenThrow(notFound);
    assertThatThrownBy(() -> broker.release(DEK, attested(), NONCE, ENCLAVE_KEY))
        .isSameAs(notFound);
  }

  @Test
  void policyCheckDryRunsEachOperationWithoutAttestation() {
    denyAllDryRuns();
    broker.assertEvidenceRequired(DEK);

    final ArgumentCaptor<DecryptRequest> decrypt = ArgumentCaptor.forClass(DecryptRequest.class);
    verify(kms).decrypt(decrypt.capture());
    assertThat(decrypt.getValue().dryRun()).isTrue();
    assertThat(decrypt.getValue().recipient()).isNull();
    assertThat(decrypt.getValue().encryptionContext()).isEqualTo(CONTEXT);
    assertThat(decrypt.getValue().keyId()).isEqualTo(KEY_ARN);

    final ArgumentCaptor<ReEncryptRequest> reEncrypt =
        ArgumentCaptor.forClass(ReEncryptRequest.class);
    verify(kms).reEncrypt(reEncrypt.capture());
    assertThat(reEncrypt.getValue().dryRun()).isTrue();
    assertThat(reEncrypt.getValue().ciphertextBlob().asByteArray()).containsExactly(1, 2, 3);
    assertThat(reEncrypt.getValue().sourceKeyId()).isEqualTo(KEY_ARN);
    assertThat(reEncrypt.getValue().sourceEncryptionContext()).isEqualTo(CONTEXT);
    assertThat(reEncrypt.getValue().destinationKeyId()).isEqualTo(KEY_ARN);
    assertThat(reEncrypt.getValue().destinationEncryptionContext()).isEqualTo(CONTEXT);

    final ArgumentCaptor<CreateGrantRequest> grants =
        ArgumentCaptor.forClass(CreateGrantRequest.class);
    verify(kms, times(9)).createGrant(grants.capture());
    assertThat(grants.getAllValues())
        .allSatisfy(
            grant -> {
              assertThat(grant.dryRun()).isTrue();
              assertThat(grant.keyId()).isEqualTo(KEY_ARN);
              assertThat(grant.operations()).containsExactly(GrantOperation.DECRYPT);
            });
    assertThat(grants.getAllValues().subList(0, 3))
        .extracting(CreateGrantRequest::constraints)
        .containsExactly(
            null,
            GrantConstraints.builder().encryptionContextEquals(CONTEXT).build(),
            GrantConstraints.builder().encryptionContextSubset(CONTEXT).build());
    assertThat(grantees()).containsExactly(SESSION_ARN, ROLE_ARN, ROOT_ARN);
  }

  @Test
  void policyCheckFailsWhenOnlyAGrantUnderTheBundlesContextWouldSucceed() {
    denyAllDryRuns();
    when(kms.createGrant(any(CreateGrantRequest.class)))
        .thenAnswer(
            call -> {
              final CreateGrantRequest grant = call.getArgument(0);
              if (grant.constraints() != null
                  && CONTEXT.equals(grant.constraints().encryptionContextEquals())) {
                throw DryRunOperationException.builder().message("would succeed").build();
              }
              throw kmsError("AccessDeniedException");
            });
    assertThatThrownBy(() -> broker.assertEvidenceRequired(DEK))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("This principal can obtain the data key with CreateGrant");
  }

  @Test
  void policyCheckFailsWhenOnlyASubsetConstrainedGrantWouldSucceed() {
    denyAllDryRuns();
    when(kms.createGrant(any(CreateGrantRequest.class)))
        .thenAnswer(
            call -> {
              final CreateGrantRequest grant = call.getArgument(0);
              if (grant.constraints() != null && grant.constraints().hasEncryptionContextSubset()) {
                throw DryRunOperationException.builder().message("would succeed").build();
              }
              throw kmsError("AccessDeniedException");
            });
    assertThatThrownBy(() -> broker.assertEvidenceRequired(DEK))
        .isInstanceOf(IllegalStateException.class)
        .hasMessage(
            "This principal can obtain the data key with CreateGrant to "
                + SESSION_ARN
                + " with EncryptionContextSubset without attestation; fix the KMS key policy");
  }

  @Test
  void policyCheckRefusesAMultiRegionKeyBeforeCallingAws() {
    final KeyBundle.Dek multiRegion =
        new KeyBundle.Dek(
            KeyBundle.Provider.AWS_KMS,
            "arn:aws:kms:us-east-1:111122223333:key/mrk-1234abcd12ab34cd56ef1234567890ab",
            CONTEXT,
            new byte[] {1});
    assertThatThrownBy(() -> broker.assertEvidenceRequired(multiRegion))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("The bundle's KMS key is a multi-Region key");
    verifyNoInteractions(kms, sts);
  }

  @Test
  void policyCheckGrantsWithoutAConstraintWhenTheBundleHasNoContext() {
    final KeyBundle.Dek noContext =
        new KeyBundle.Dek(KeyBundle.Provider.AWS_KMS, KEY_ARN, Map.of(), new byte[] {1});
    denyAllDryRuns();
    broker.assertEvidenceRequired(noContext);
    final ArgumentCaptor<CreateGrantRequest> grants =
        ArgumentCaptor.forClass(CreateGrantRequest.class);
    verify(kms, times(3)).createGrant(grants.capture());
    assertThat(grants.getAllValues()).allSatisfy(grant -> assertThat(grant.constraints()).isNull());
  }

  @Test
  void policyCheckGrantsToBothAccountRootsForAKeyInAnotherAccount() {
    callerIs("arn:aws:sts::444455556666:assumed-role/signer-host/i-0abc");
    denyAllDryRuns();
    broker.assertEvidenceRequired(DEK);
    assertThat(grantees())
        .containsExactly(
            "arn:aws:sts::444455556666:assumed-role/signer-host/i-0abc",
            "arn:aws:iam::444455556666:role/signer-host",
            "arn:aws:iam::444455556666:root",
            ROOT_ARN);
  }

  @Test
  void policyCheckFailsWhenOnlyAGrantToTheCallersRoleWouldSucceed() {
    denyAllDryRuns();
    when(kms.createGrant(any(CreateGrantRequest.class)))
        .thenAnswer(
            call -> {
              if (call.<CreateGrantRequest>getArgument(0).granteePrincipal().equals(ROLE_ARN)) {
                throw DryRunOperationException.builder().message("would succeed").build();
              }
              throw kmsError("AccessDeniedException");
            });
    assertThatThrownBy(() -> broker.assertEvidenceRequired(DEK))
        .isInstanceOf(IllegalStateException.class)
        .hasMessage(
            "This principal can obtain the data key with CreateGrant to "
                + ROLE_ARN
                + " with no constraint"
                + " without attestation; fix the KMS key policy");
  }

  @Test
  void policyCheckGrantsToAnIamUserAndTheAccountRoot() {
    callerIs("arn:aws:iam::111122223333:user/ops/alice");
    denyAllDryRuns();
    broker.assertEvidenceRequired(DEK);
    assertThat(grantees()).containsExactly("arn:aws:iam::111122223333:user/ops/alice", ROOT_ARN);
  }

  @Test
  void policyCheckTriesTheAccountRootOnceWhenItIsTheCaller() {
    callerIs(ROOT_ARN);
    denyAllDryRuns();
    broker.assertEvidenceRequired(DEK);
    assertThat(grantees()).containsExactly(ROOT_ARN);
  }

  @Test
  void policyCheckFailsWhenStsCannotNameTheCaller() {
    denyAllDryRuns();
    when(sts.getCallerIdentity())
        .thenThrow(StsException.builder().message("expired token").build());
    assertThatThrownBy(() -> broker.assertEvidenceRequired(DEK))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("Cannot identify the caller with STS: expired token");
    verify(kms, never()).createGrant(any(CreateGrantRequest.class));
  }

  @Test
  void policyCheckAsksForWhatTheReleaseAsksFor() {
    when(kms.reEncrypt(any(ReEncryptRequest.class))).thenThrow(kmsError("AccessDeniedException"));
    when(kms.createGrant(any(CreateGrantRequest.class)))
        .thenThrow(kmsError("AccessDeniedException"));
    when(kms.decrypt(any(DecryptRequest.class)))
        .thenThrow(kmsError("AccessDeniedException"))
        .thenReturn(
            DecryptResponse.builder()
                .ciphertextForRecipient(SdkBytes.fromByteArray(new byte[] {0x30}))
                .build());
    broker.assertEvidenceRequired(DEK);
    broker.release(DEK, attested(), NONCE, ENCLAVE_KEY);
    final ArgumentCaptor<DecryptRequest> requests = ArgumentCaptor.forClass(DecryptRequest.class);
    verify(kms, times(2)).decrypt(requests.capture());
    final DecryptRequest dryRun = requests.getAllValues().get(0);
    final DecryptRequest release = requests.getAllValues().get(1);
    assertThat(dryRun.toBuilder().dryRun(null).recipient(release.recipient()).build())
        .isEqualTo(release);
  }

  @ParameterizedTest
  @ValueSource(strings = {"Decrypt", "ReEncrypt", "CreateGrant"})
  void policyCheckFailsWhenADryRunWouldSucceed(final String operation) {
    denyAllDryRuns();
    final DryRunOperationException wouldSucceed =
        DryRunOperationException.builder().message("would succeed").build();
    switch (operation) {
      case "Decrypt" -> doThrow(wouldSucceed).when(kms).decrypt(any(DecryptRequest.class));
      case "ReEncrypt" -> doThrow(wouldSucceed).when(kms).reEncrypt(any(ReEncryptRequest.class));
      default -> doThrow(wouldSucceed).when(kms).createGrant(any(CreateGrantRequest.class));
    }
    assertThatThrownBy(() -> broker.assertEvidenceRequired(DEK))
        .isInstanceOf(IllegalStateException.class)
        .hasMessage(
            "This principal can obtain the data key with "
                + (operation.equals("CreateGrant")
                    ? "CreateGrant to " + SESSION_ARN + " with no constraint"
                    : operation)
                + " without attestation; fix the KMS key policy");
  }

  @Test
  void policyCheckFailsWhenADryRunReturnsWithoutError() {
    when(kms.decrypt(any(DecryptRequest.class))).thenReturn(DecryptResponse.builder().build());
    assertThatThrownBy(() -> broker.assertEvidenceRequired(DEK))
        .isInstanceOf(IllegalStateException.class)
        .hasMessage(
            "This principal can obtain the data key with Decrypt without attestation; fix the"
                + " KMS key policy");
  }

  @Test
  void policyCheckLetsANetworkErrorThrough() {
    when(kms.decrypt(any(DecryptRequest.class)))
        .thenThrow(SdkClientException.create("connection refused"));
    assertThatThrownBy(() -> broker.assertEvidenceRequired(DEK))
        .isInstanceOf(SdkClientException.class)
        .hasMessage("connection refused");
  }

  @Test
  void policyCheckFailsOnAKmsErrorWithoutDetails() {
    when(kms.decrypt(any(DecryptRequest.class)))
        .thenThrow(KmsException.builder().statusCode(500).message("no details").build());
    assertThatThrownBy(() -> broker.assertEvidenceRequired(DEK))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageStartingWith("KMS key policy check of Decrypt failed: no details");
  }

  @Test
  void releaseLetsAKmsErrorWithoutDetailsThrough() {
    final KmsException noDetails =
        (KmsException) KmsException.builder().statusCode(500).message("no details").build();
    when(kms.decrypt(any(DecryptRequest.class))).thenThrow(noDetails);
    assertThatThrownBy(() -> broker.release(DEK, attested(), NONCE, ENCLAVE_KEY))
        .isSameAs(noDetails);
  }

  @Test
  void forReleaseBuildsClientsInTheRegionOfTheKeyArn() {
    final KeyBundle.Dek euDek =
        new KeyBundle.Dek(
            KeyBundle.Provider.AWS_KMS,
            "arn:aws:kms:eu-west-1:111122223333:key/test",
            CONTEXT,
            new byte[] {1});
    try (AwsKmsKeyReleaseBroker released = AwsKmsKeyReleaseBroker.forRelease(euDek)) {
      assertThat(released.regions()).containsOnly(Region.EU_WEST_1);
      assertThatThrownBy(released::newDataKey)
          .isInstanceOf(IllegalStateException.class)
          .hasMessage("A KMS key id is required to create a data key");
    }
  }

  @Test
  void createBuildsClientsInTheGivenRegion() {
    try (AwsKmsKeyReleaseBroker created = AwsKmsKeyReleaseBroker.create("ap-southeast-2", "k")) {
      assertThat(created.regions()).containsOnly(Region.AP_SOUTHEAST_2);
    }
  }

  @Test
  void forReleaseRefusesADevBundleByItsProvider() {
    final KeyBundle.Dek devDek =
        new KeyBundle.Dek(KeyBundle.Provider.DEV, "dev", Map.of(), new byte[60]);
    assertThatThrownBy(() -> AwsKmsKeyReleaseBroker.forRelease(devDek))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("The bundle was sealed with provider dev, but the aws-kms broker was given");
  }

  @Test
  void policyCheckFailsOnAnyOtherError() {
    when(kms.decrypt(any(DecryptRequest.class))).thenThrow(kmsError("NotFoundException"));
    assertThatThrownBy(() -> broker.assertEvidenceRequired(DEK))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("NotFoundException");
  }

  @Test
  void refusesADataKeyFromAnotherProvider() {
    final KeyBundle.Dek devDek =
        new KeyBundle.Dek(KeyBundle.Provider.DEV, "dev", Map.of(), new byte[60]);
    assertThatThrownBy(() -> broker.release(devDek, attested(), NONCE, ENCLAVE_KEY))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("The bundle was sealed with provider dev, but the aws-kms broker was given");
    assertThatThrownBy(() -> broker.assertEvidenceRequired(devDek))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("provider dev");
    verifyNoInteractions(kms);
  }

  @Test
  void refusesEvidenceOfAnotherType() {
    final Evidence dev = new Evidence(Protocol.EVIDENCE_DEV, new byte[] {9}, new byte[] {9});
    assertThatThrownBy(() -> broker.release(DEK, dev, NONCE, ENCLAVE_KEY))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("The aws-kms broker accepts evidence type 1, but the enclave produced type 0");
    verifyNoInteractions(kms);
  }

  @Test
  void acceptsOnlyTheAwsNitroPlatform() {
    broker.checkPlatform(Protocol.PLATFORM_AWS_NITRO);
    assertThatThrownBy(() -> broker.checkPlatform(Protocol.PLATFORM_DEV))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage(
            "The aws-kms broker releases data keys only to an enclave on platform aws-nitro, but"
                + " the enclave runs dev");
    assertThatThrownBy(() -> broker.checkPlatform(7))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageEndingWith("but the enclave runs platform-7");
    verifyNoInteractions(kms);
  }

  @Test
  void closeClosesBothClients() {
    broker.close();
    verify(kms).close();
    verify(sts).close();
  }

  @Test
  void closeClosesStsWhenClosingKmsFails() {
    doThrow(new IllegalStateException("kms")).when(kms).close();
    assertThatThrownBy(broker::close).hasMessage("kms");
    verify(sts).close();
  }

  @Test
  void roleComesFromAnAssumedRoleSession() {
    assertThat(AwsKmsKeyReleaseBroker.roleOf(SESSION_ARN)).contains(ROLE_ARN);
    assertThat(
            AwsKmsKeyReleaseBroker.roleOf(
                "arn:aws-cn:sts::444455556666:assumed-role/signer/botocore-session-1"))
        .contains("arn:aws-cn:iam::444455556666:role/signer");
    assertThat(AwsKmsKeyReleaseBroker.roleOf("arn:aws:iam::111122223333:user/alice")).isEmpty();
    assertThat(AwsKmsKeyReleaseBroker.roleOf("arn:aws:sts::111122223333:federated-user/bob"))
        .isEmpty();
    assertThat(AwsKmsKeyReleaseBroker.roleOf("arn:aws:sts::111122223333:assumed-role/x")).isEmpty();
    assertThat(AwsKmsKeyReleaseBroker.roleOf("arn:aws:sts::111122223333:assumed-role//s"))
        .isEmpty();
    assertThat(AwsKmsKeyReleaseBroker.roleOf("not-an-arn")).isEmpty();
    // each check on its own: an IAM ARN shaped like a session, an STS ARN that isn't one
    assertThat(AwsKmsKeyReleaseBroker.roleOf("arn:aws:iam::111122223333:assumed-role/x/s"))
        .isEmpty();
    assertThat(AwsKmsKeyReleaseBroker.roleOf("arn:aws:sts::111122223333:federated-user/x/s"))
        .isEmpty();
  }

  @Test
  void arnRegionIsEmptyForABareKeyIdOrAlias() {
    assertThat(AwsKmsKeyReleaseBroker.arnRegion(KEY_ARN)).contains("us-east-1");
    assertThat(AwsKmsKeyReleaseBroker.arnRegion("arn:aws:kms:eu-west-1:111122223333:alias/test"))
        .contains("eu-west-1");
    assertThat(AwsKmsKeyReleaseBroker.arnRegion("alias/test")).isEmpty();
    assertThat(AwsKmsKeyReleaseBroker.arnRegion("1234abcd-12ab-34cd-56ef-1234567890ab")).isEmpty();
    assertThatThrownBy(() -> AwsKmsKeyReleaseBroker.arnRegion("arn:aws:s3:us-east-1:111:bucket/x"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void accountRootComesFromTheKeyArn() {
    assertThat(AwsKmsKeyReleaseBroker.accountRootOf(KEY_ARN))
        .isEqualTo("arn:aws:iam::111122223333:root");
    assertThat(AwsKmsKeyReleaseBroker.accountRootOf("arn:aws-cn:kms:cn-north-1:444455556666:key/x"))
        .isEqualTo("arn:aws-cn:iam::444455556666:root");
    assertThatThrownBy(() -> AwsKmsKeyReleaseBroker.accountRootOf("arn:aws:kms:us-east-1::key/x"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "foo:aws:kms:us-east-1:111122223333:key/k",
        "arn::kms:us-east-1:111122223333:key/k",
        "arn:aws:s3:us-east-1:111122223333:key/k",
        "arn:aws:kms::111122223333:key/k",
        "arn:aws:kms:us east-1:111122223333:key/k",
        "arn:aws:kms:us-east-1:1111:key/k",
        "arn:aws:kms:us-east-1:111122223333:alias/k",
        "arn:aws:kms:us-east-1:111122223333:key/",
        "arn:aws:kms:us-east-1:111122223333:key/k\n",
        "x arn:aws:kms:us-east-1:111122223333:key/k",
        "arn:aws:kms:us-east-1:111122223333:key/k x"
      })
  void refusesAnythingButAKeyArn(final String arn) {
    assertThatThrownBy(() -> AwsKmsKeyReleaseBroker.accountRootOf(arn))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Not a KMS key ARN: " + arn);
  }

  // ------------------------------------------------------------------ enclave TLS key

  private static final byte[] NONCE = TestAttestationDocuments.filled(32, 0x11);
  private static final byte[] ENCLAVE_KEY = TestAttestationDocuments.filled(91, 0x22);

  /**
   * Evidence whose attestation document carries {@link #NONCE} and, as the enclave writes it, its
   * TLS key {@link #ENCLAVE_KEY} in the user data.
   */
  private static Evidence attested() {
    return evidence(TestAttestationDocuments.document(NONCE, ENCLAVE_KEY));
  }

  @Test
  void releaseRefusesAnotherNonceOrNoneBeforeAskingKms() {
    final String message =
        "The enclave's attestation document does not carry this provisioning's nonce";
    // differs in the last byte only, so that a comparison of a prefix does not pass
    final byte[] otherNonce = NONCE.clone();
    otherNonce[otherNonce.length - 1] ^= 1;
    assertThatThrownBy(() -> broker.release(DEK, attested(), otherNonce, ENCLAVE_KEY))
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage(message);
    // shorter and longer, with the same start
    for (final byte[] documentNonce : List.of(Arrays.copyOf(NONCE, 31), Arrays.copyOf(NONCE, 33))) {
      final Evidence other =
          evidence(TestAttestationDocuments.document(documentNonce, ENCLAVE_KEY));
      assertThatThrownBy(() -> broker.release(DEK, other, NONCE, ENCLAVE_KEY))
          .isInstanceOf(EnclaveHostException.class)
          .hasMessage(message);
    }
    final Evidence noNonce = evidence(TestAttestationDocuments.document(null, ENCLAVE_KEY));
    assertThatThrownBy(() -> broker.release(DEK, noNonce, NONCE, ENCLAVE_KEY))
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage(message);
    // with evidence from an earlier request, the broker does not ask KMS
    verifyNoInteractions(kms);
  }

  @Test
  void releaseRefusesAnotherTlsKeyOrNoneBeforeAskingKms() {
    final String message =
        "The enclave's TLS key is not the key in its attestation document: something between"
            + " this instance and the enclave answered the connection";
    final byte[] otherKey = TestAttestationDocuments.filled(91, 0x23);
    assertThatThrownBy(() -> broker.release(DEK, attested(), NONCE, otherKey))
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage(message);
    final Evidence noUserData = evidence(TestAttestationDocuments.document(NONCE, null));
    assertThatThrownBy(() -> broker.release(DEK, noUserData, NONCE, ENCLAVE_KEY))
        .isInstanceOf(EnclaveHostException.class)
        .hasMessage(message);
    // with evidence from an enclave other than the one at the end of the connection, neither
    verifyNoInteractions(kms);
  }

  @Test
  void releaseRefusesADocumentThatDoesNotParseBeforeAskingKms() {
    assertThatThrownBy(() -> broker.release(DEK, evidence(new byte[] {1, 2}), NONCE, ENCLAVE_KEY))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Cannot read the attestation document");
    verifyNoInteractions(kms);
  }
}
