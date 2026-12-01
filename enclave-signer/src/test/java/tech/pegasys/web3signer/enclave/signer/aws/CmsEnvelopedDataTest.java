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
package tech.pegasys.web3signer.enclave.signer.aws;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import tech.pegasys.web3signer.enclave.signer.aws.CmsEnvelopedData.FormatException;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.function.Consumer;
import java.util.stream.Stream;

import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Builds envelopes byte by byte, so that each test can break one thing and check which rule of the
 * reader refuses it.
 */
class CmsEnvelopedDataTest {
  private static final HexFormat HEX = HexFormat.of();
  private static final int SEQUENCE = 0x30;
  private static final int SET = 0x31;
  private static final int INTEGER = 0x02;
  private static final int OCTET_STRING = 0x04;
  private static final int NULL = 0x05;
  private static final int OID = 0x06;
  private static final int CONTEXT_0 = 0xa0;
  private static final int CONTEXT_0_PRIMITIVE = 0x80;

  private static final String ENVELOPED_DATA = "2a864886f70d010703";
  private static final String DATA = "2a864886f70d010701";
  private static final String RSAES_OAEP = "2a864886f70d010107";
  private static final String RSA_ENCRYPTION = "2a864886f70d010101";
  private static final String AES128_CBC = "608648016503040102";
  private static final String AES192_CBC = "608648016503040116";
  private static final String AES256_CBC = "60864801650304012a";
  private static final String AES256_GCM = "60864801650304012e";

  private static final byte[] KEY = filled(256, 1);
  private static final byte[] IV = filled(16, 2);
  private static final byte[] CONTENT = filled(48, 3);

  /**
   * The message as KMS sends it, with each part replaceable. Lengths are indefinite or definite.
   */
  private static final class Envelope {
    int contentInfoTag = SEQUENCE;
    byte[] contentType = oid(ENVELOPED_DATA);
    int explicitTag = CONTEXT_0;
    int envelopedTag = SEQUENCE;
    byte[] version = integer(2);
    byte[] originatorInfo = {};
    int recipientInfosTag = SET;
    int recipientTag = SEQUENCE;
    byte[] recipientVersion = integer(2);
    byte[] rid = tlv(CONTEXT_0_PRIMITIVE, filled(32, 9));
    byte[] keyAlgorithm = tlv(SEQUENCE, oid(RSAES_OAEP), tlv(SEQUENCE));
    byte[] encryptedKey = tlv(OCTET_STRING, KEY);
    byte[] moreRecipients = {};
    int encryptedContentInfoTag = SEQUENCE;
    byte[] innerContentType = oid(DATA);
    byte[] contentAlgorithm = tlv(SEQUENCE, oid(AES256_CBC), tlv(OCTET_STRING, IV));
    byte[] content; // default: the form that matches the lengths
    byte[] afterEncryptedContentInfo = {};
    byte[] afterContentInfo = {};

    byte[] build(final boolean indefinite) {
      final byte[] recipient = tlv(recipientTag, recipientVersion, rid, keyAlgorithm, encryptedKey);
      final byte[] encryptedContent =
          content != null
              ? content
              : indefinite
                  ? container(true, CONTEXT_0, tlv(OCTET_STRING, CONTENT))
                  : tlv(CONTEXT_0_PRIMITIVE, CONTENT);
      final byte[] encrypted =
          container(
              indefinite,
              encryptedContentInfoTag,
              innerContentType,
              contentAlgorithm,
              encryptedContent);
      final byte[] enveloped =
          container(
              indefinite,
              envelopedTag,
              version,
              originatorInfo,
              tlv(recipientInfosTag, recipient, moreRecipients),
              encrypted,
              afterEncryptedContentInfo);
      return cat(
          container(
              indefinite,
              contentInfoTag,
              contentType,
              container(indefinite, explicitTag, enveloped)),
          afterContentInfo);
    }
  }

  private static byte[] build(final boolean indefinite, final Consumer<Envelope> change) {
    final Envelope envelope = new Envelope();
    change.accept(envelope);
    return envelope.build(indefinite);
  }

  private static byte[] filled(final int size, final int value) {
    final byte[] bytes = new byte[size];
    Arrays.fill(bytes, (byte) value);
    return bytes;
  }

  private static byte[] cat(final byte[]... parts) {
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    for (final byte[] part : parts) {
      out.writeBytes(part);
    }
    return out.toByteArray();
  }

  private static byte[] tlv(final int tag, final byte[]... parts) {
    final byte[] body = cat(parts);
    final byte[] header;
    if (body.length < 0x80) {
      header = new byte[] {(byte) tag, (byte) body.length};
    } else if (body.length < 0x100) {
      header = new byte[] {(byte) tag, (byte) 0x81, (byte) body.length};
    } else if (body.length < 0x10000) {
      header = new byte[] {(byte) tag, (byte) 0x82, (byte) (body.length >> 8), (byte) body.length};
    } else {
      header =
          new byte[] {
            (byte) tag,
            (byte) 0x83,
            (byte) (body.length >> 16),
            (byte) (body.length >> 8),
            (byte) body.length
          };
    }
    return cat(header, body);
  }

  private static byte[] indefinite(final int tag, final byte[]... parts) {
    return cat(new byte[] {(byte) tag, (byte) 0x80}, cat(parts), new byte[] {0, 0});
  }

  private static byte[] container(final boolean indefinite, final int tag, final byte[]... parts) {
    return indefinite ? indefinite(tag, parts) : tlv(tag, parts);
  }

  private static byte[] oid(final String hex) {
    return tlv(OID, HEX.parseHex(hex));
  }

  private static byte[] integer(final int value) {
    return tlv(INTEGER, new byte[] {(byte) value});
  }

  private static byte[] resource(final String name) throws IOException {
    try (InputStream in = CmsEnvelopedDataTest.class.getResourceAsStream("/" + name)) {
      return HEX.parseHex(new String(in.readAllBytes(), StandardCharsets.US_ASCII).trim());
    }
  }

  private static void assertRefused(final byte[] bytes, final String message) {
    assertThatThrownBy(() -> CmsEnvelopedData.parse(bytes))
        .isExactlyInstanceOf(FormatException.class)
        .hasMessage(message);
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void readsTheFieldsOfAnEnvelopeWithIndefiniteOrDefiniteLengths(final boolean indefinite)
      throws Exception {
    final CmsEnvelopedData envelope = CmsEnvelopedData.parse(build(indefinite, e -> {}));

    assertThat(envelope.encryptedKey()).isEqualTo(KEY);
    assertThat(envelope.iv()).isEqualTo(IV);
    assertThat(envelope.encryptedContent()).isEqualTo(CONTENT);
  }

  /** The AWS sample with primitive [0] encrypted content. */
  @Test
  void parsesTheAwsSample() throws Exception {
    final CmsEnvelopedData envelope =
        CmsEnvelopedData.parse(resource("kms-cms-vectors/input_ber_w_ctx.hex"));
    assertThat(envelope.encryptedKey())
        .isEqualTo(resource("kms-cms-vectors/encrypted_key_out_w_ctx.hex"));
    assertThat(envelope.iv()).isEqualTo(resource("kms-cms-vectors/iv_out_w_ctx.hex"));
    assertThat(envelope.encryptedContent())
        .isEqualTo(resource("kms-cms-vectors/ciphertext_out_w_ctx.hex"));
  }

  @ParameterizedTest
  @ValueSource(strings = {AES128_CBC, AES192_CBC, AES256_GCM, RSA_ENCRYPTION})
  void aContentCipherThatIsNotAes256CbcIsRefused(final String cipher) {
    assertRefused(
        build(true, e -> e.contentAlgorithm = tlv(SEQUENCE, oid(cipher), tlv(OCTET_STRING, IV))),
        "content cipher is not AES-256-CBC");
  }

  @Test
  void aMessageThatIsNotAnEnvelopedDataIsRefused() {
    assertRefused(build(true, e -> e.contentType = oid(DATA)), "not an EnvelopedData");
  }

  @Test
  void keyEncryptionOtherThanRsaOaepIsRefused() {
    assertRefused(
        build(true, e -> e.keyAlgorithm = tlv(SEQUENCE, oid(RSA_ENCRYPTION), tlv(NULL))),
        "key encryption is not RSA-OAEP");
  }

  @ParameterizedTest
  @ValueSource(ints = {15, 17})
  void anIvOtherThan16BytesIsRefused(final int size) {
    assertRefused(
        build(
            true,
            e ->
                e.contentAlgorithm =
                    tlv(SEQUENCE, oid(AES256_CBC), tlv(OCTET_STRING, filled(size, 2)))),
        "iv must be 16 bytes");
  }

  @Test
  void contentInSeveralChunksIsJoined() throws Exception {
    final byte[] bytes =
        build(
            true,
            e ->
                e.content =
                    indefinite(
                        CONTEXT_0,
                        tlv(OCTET_STRING, Arrays.copyOf(CONTENT, 20)),
                        tlv(OCTET_STRING, Arrays.copyOfRange(CONTENT, 20, 48))));

    assertThat(CmsEnvelopedData.parse(bytes).encryptedContent()).isEqualTo(CONTENT);
  }

  @Test
  void definiteChunksAreJoined() throws Exception {
    final byte[] bytes =
        build(
            false,
            e ->
                e.content =
                    tlv(
                        CONTEXT_0,
                        tlv(OCTET_STRING, Arrays.copyOf(CONTENT, 20)),
                        tlv(OCTET_STRING, Arrays.copyOfRange(CONTENT, 20, 48))));

    assertThat(CmsEnvelopedData.parse(bytes).encryptedContent()).isEqualTo(CONTENT);
  }

  @Test
  void contentThatIsNeitherPrimitiveNorChunksIsRefused() {
    assertRefused(build(true, e -> e.content = tlv(OCTET_STRING, CONTENT)), "unexpected tag");
    assertRefused(
        build(true, e -> e.content = indefinite(CONTEXT_0, tlv(SEQUENCE, CONTENT))),
        "unexpected tag");
  }

  @Test
  void anOriginatorInfoIsSkipped() throws Exception {
    final byte[] bytes = build(true, e -> e.originatorInfo = tlv(CONTEXT_0, tlv(SET)));

    assertThat(CmsEnvelopedData.parse(bytes).encryptedKey()).isEqualTo(KEY);
  }

  @Test
  void recipientInfosThatAreNotASetAreRefused() {
    assertRefused(build(true, e -> e.recipientInfosTag = SEQUENCE), "unexpected tag");
  }

  private static Stream<Arguments> elementsWithAWrongTag() {
    final byte[] integer = tlv(INTEGER, new byte[] {1});
    return Stream.of(
        change("the ContentInfo", e -> e.contentInfoTag = SET),
        change("the content type", e -> e.contentType = integer),
        change("the explicit [0]", e -> e.explicitTag = SEQUENCE),
        change("the EnvelopedData", e -> e.envelopedTag = SET),
        change("the recipient", e -> e.recipientTag = SET),
        change("the key encryption algorithm", e -> e.keyAlgorithm = tlv(SET, oid(RSAES_OAEP))),
        change("the key encryption OID", e -> e.keyAlgorithm = tlv(SEQUENCE, integer)),
        change("the encrypted key", e -> e.encryptedKey = tlv(CONTEXT_0_PRIMITIVE, KEY)),
        change("the EncryptedContentInfo", e -> e.encryptedContentInfoTag = SET),
        change(
            "the content encryption algorithm",
            e -> e.contentAlgorithm = tlv(SET, oid(AES256_CBC), tlv(OCTET_STRING, IV))),
        change(
            "the content cipher OID",
            e -> e.contentAlgorithm = tlv(SEQUENCE, integer, tlv(OCTET_STRING, IV))),
        change(
            "the IV",
            e ->
                e.contentAlgorithm = tlv(SEQUENCE, oid(AES256_CBC), tlv(CONTEXT_0_PRIMITIVE, IV))));
  }

  private static Arguments change(final String element, final Consumer<Envelope> change) {
    return Arguments.of(Named.of(element, change));
  }

  @ParameterizedTest(name = "{0}")
  @MethodSource("elementsWithAWrongTag")
  void anElementWithAWrongTagIsRefused(final Consumer<Envelope> change) {
    assertRefused(build(true, change), "unexpected tag");
  }

  /** Their values are not read, so the tags of the versions and the inner content type are not. */
  @Test
  void theVersionsAndTheInnerContentTypeCanBeAnyElement() throws Exception {
    final byte[] bytes =
        build(
            true,
            e -> {
              e.version = tlv(OCTET_STRING, new byte[] {1});
              e.recipientVersion = tlv(NULL);
              e.innerContentType = tlv(INTEGER, new byte[] {7});
            });

    assertThat(CmsEnvelopedData.parse(bytes).encryptedKey()).isEqualTo(KEY);
  }

  /** What the reader does not need to decrypt is not looked at: see the class comment. */
  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void whatIsNotNeededToDecryptIsIgnored(final boolean indefinite) throws Exception {
    final byte[] bytes =
        build(
            indefinite,
            e -> {
              e.version = integer(0);
              e.recipientVersion = integer(0);
              e.rid = tlv(SEQUENCE, tlv(SEQUENCE), integer(7)); // issuerAndSerialNumber
              e.keyAlgorithm = tlv(SEQUENCE, oid(RSAES_OAEP), tlv(NULL));
              e.moreRecipients = tlv(SEQUENCE, integer(2), tlv(OCTET_STRING, filled(5, 5)));
              e.innerContentType = oid(RSAES_OAEP);
              e.afterEncryptedContentInfo = tlv(0xa1, tlv(SET));
              e.afterContentInfo = new byte[] {1, 2, 3};
            });

    final CmsEnvelopedData envelope = CmsEnvelopedData.parse(bytes);
    assertThat(envelope.encryptedKey()).isEqualTo(KEY);
    assertThat(envelope.iv()).isEqualTo(IV);
    assertThat(envelope.encryptedContent()).isEqualTo(CONTENT);
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void anyTruncationIsRefused(final boolean indefinite) {
    final byte[] bytes = build(indefinite, e -> {});
    for (int length = 0; length < bytes.length; length++) {
      final byte[] truncated = Arrays.copyOf(bytes, length);
      assertThatThrownBy(() -> CmsEnvelopedData.parse(truncated))
          .isExactlyInstanceOf(FormatException.class);
    }
  }

  // The rules of the reader are tested with the element it reads without interpreting, the rid.

  @Test
  void aTagNumberAbove30IsRefused() {
    assertRefused(
        build(true, e -> e.rid = new byte[] {(byte) 0x9f, 0x01, 0x00}), "tag number above 30");
  }

  @Test
  void aLengthOfLengthAbove4IsRefused() {
    assertRefused(
        build(true, e -> e.rid = new byte[] {(byte) 0x80, (byte) 0x85, 0, 0, 0, 0, 1, 0}),
        "length");
  }

  /** Read as an int, the length would be -6 and the end-of-contents search would never advance. */
  @Test
  @Timeout(value = 10, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
  void aLengthAboveIntMaxIsRefused() {
    assertRefused(
        build(
            true,
            e ->
                e.rid =
                    new byte[] {
                      (byte) 0xa0,
                      (byte) 0x80, // indefinite [0]
                      (byte) 0x80,
                      (byte) 0x84,
                      (byte) 0xff,
                      (byte) 0xff,
                      (byte) 0xff,
                      (byte) 0xfa,
                      0,
                      0
                    }),
        "element runs past its parent");
  }

  @Test
  void anIndefiniteLengthOnAPrimitiveIsRefused() {
    assertRefused(
        build(true, e -> e.rid = new byte[] {(byte) 0x80, (byte) 0x80, 0, 0}),
        "indefinite length on a primitive");
  }

  @Test
  void anElementRunningPastItsParentIsRefused() {
    assertRefused(
        build(true, e -> e.rid = new byte[] {(byte) 0x80, (byte) 0x82, (byte) 0xff, (byte) 0xff}),
        "element runs past its parent");
  }

  @Test
  void anIndefiniteElementWithoutEndOfContentsIsRefused() {
    assertRefused(
        build(true, e -> e.rid = new byte[] {(byte) 0xa0, (byte) 0x80, 0x01, 0x01, 0x00}),
        "missing end-of-contents");
  }

  private static byte[] nested(final int levels) {
    final byte[] bytes = new byte[levels * 4];
    for (int i = 0; i < levels; i++) {
      bytes[2 * i] = (byte) 0xa0;
      bytes[2 * i + 1] = (byte) 0x80; // the end-of-contents markers stay 0, 0
    }
    return bytes;
  }

  // The rid is read by its own cursor inside a definite SET, so nested(n) reaches depth n.
  @Test
  void nestingUpToTheLimitIsRead() throws Exception {
    assertThat(CmsEnvelopedData.parse(build(true, e -> e.rid = nested(12))).encryptedKey())
        .isEqualTo(KEY);
  }

  @Test
  void nestingOneBeyondTheLimitIsRefused() {
    assertRefused(build(true, e -> e.rid = nested(13)), "nesting too deep");
  }

  @Test
  void deepNestingIsRefusedAndDoesNotOverflowTheStack() {
    assertRefused(build(true, e -> e.rid = nested(10_000)), "nesting too deep");
  }
}
