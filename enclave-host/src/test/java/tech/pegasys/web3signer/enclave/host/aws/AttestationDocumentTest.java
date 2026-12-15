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
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.array;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.bstr;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.concat;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.coseSign1;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.document;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.filled;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.head;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.indefiniteMap;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.map;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.payload;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.tstr;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.uint;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.ECPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class AttestationDocumentTest {
  private static final byte[] NONCE = filled(32, 0x5a);
  private static final byte[] USER_DATA = filled(91, 0x6b);
  private static final byte[] PROTECTED_HEADER = {(byte) 0xa1, 0x01, 0x38, 0x22};

  private static void assertRefused(final byte[] document, final String messagePart) {
    assertThatThrownBy(() -> AttestationDocument.parse(document))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageStartingWith("Cannot read the attestation document")
        .hasMessageContaining(messagePart);
  }

  private static byte[] nonceOf(final byte[] document) {
    return AttestationDocument.parse(document).nonce().orElseThrow();
  }

  private static byte[] resource(final String name) throws IOException {
    try (InputStream in = AttestationDocumentTest.class.getResourceAsStream(name)) {
      return in.readAllBytes();
    }
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void readsTheNonceAndTheUserDataOfATaggedOrUntaggedDocument(final boolean tagged) {
    final AttestationDocument parsed =
        AttestationDocument.parse(coseSign1(payload(NONCE, USER_DATA), tagged));
    assertThat(parsed.nonce()).hasValueSatisfying(n -> assertThat(n).isEqualTo(NONCE));
    assertThat(parsed.userData()).hasValueSatisfying(u -> assertThat(u).isEqualTo(USER_DATA));
  }

  @Test
  void aNullOrMissingFieldIsEmpty() {
    final AttestationDocument nulls = AttestationDocument.parse(document(null, null));
    assertThat(nulls.nonce()).isEmpty();
    assertThat(nulls.userData()).isEmpty();
    final byte[] payload = map(tstr("module_id"), tstr("i-0"), tstr("pcrs"), map());
    final AttestationDocument missing = AttestationDocument.parse(coseSign1(payload, true));
    assertThat(missing.nonce()).isEmpty();
    assertThat(missing.userData()).isEmpty();
  }

  @Test
  void readsADefiniteLengthPayload() {
    final byte[] payload = map(tstr("user_data"), bstr(USER_DATA), tstr("nonce"), bstr(NONCE));
    final AttestationDocument parsed = AttestationDocument.parse(coseSign1(payload, false));
    assertThat(parsed.nonce()).hasValueSatisfying(n -> assertThat(n).isEqualTo(NONCE));
    assertThat(parsed.userData()).hasValueSatisfying(u -> assertThat(u).isEqualTo(USER_DATA));
  }

  @Test
  void readsADocumentFromAnEnclaveWithATlsKeyInUserData()
      throws IOException, GeneralSecurityException {
    // GET_EVIDENCE from an enclave in production mode on a Nitro instance, asked with this nonce;
    // the enclave build put its TLS key into user_data
    final AttestationDocument parsed =
        AttestationDocument.parse(resource("nitro-attestation-document.cbor"));
    assertThat(parsed.nonce())
        .hasValueSatisfying(
            n ->
                assertThat(n)
                    .isEqualTo(
                        HexFormat.of()
                            .parseHex(
                                "a1f76ff47c16ffb6d923ea7f65012b8b598a784dc011a9c317e63d83fd436d61")));
    // user_data: the enclave's TLS key, an EC P-256 SubjectPublicKeyInfo
    final ECPublicKey key =
        (ECPublicKey)
            KeyFactory.getInstance("EC")
                .generatePublic(new X509EncodedKeySpec(parsed.userData().orElseThrow()));
    assertThat(key.getParams().getCurve().getField().getFieldSize()).isEqualTo(256);
  }

  @Test
  void readsADocumentFromAnEnclaveWithoutUserData() throws IOException {
    // GET_EVIDENCE from the enclave image of 26.12.0+5-g13e7f3e0 (before the TLS transport) in
    // production mode on a Nitro instance, asked with this nonce: untagged, user_data null
    final AttestationDocument parsed =
        AttestationDocument.parse(resource("nitro-attestation-document-without-user-data.cbor"));
    assertThat(parsed.nonce())
        .hasValueSatisfying(
            n ->
                assertThat(n)
                    .isEqualTo(
                        HexFormat.of()
                            .parseHex(
                                "7c1d3b2e5a0f4968b1e2d3c4a5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718")));
    assertThat(parsed.userData()).isEmpty();
  }

  @Test
  void readsIndefiniteLengthsAnywhere() {
    // 0, 1, ..., 31: chunks joined in another order give other bytes
    final byte[] nonce = new byte[32];
    for (int i = 0; i < nonce.length; i++) {
      nonce[i] = (byte) i;
    }
    final byte[] startArray = {(byte) 0x9f};
    final byte[] startBytes = {0x5f};
    final byte[] startText = {0x7f};
    final byte[] end = {(byte) 0xff};
    final byte[] payload =
        indefiniteMap(
            tstr("cabundle"),
            concat(startArray, bstr(filled(3, 1)), bstr(filled(4, 2)), end),
            tstr("pcrs"),
            indefiniteMap(uint(0), bstr(filled(48, 0))),
            // the key and the nonce in chunks, and a field after them
            concat(startText, tstr("non"), tstr("ce"), end),
            concat(startBytes, bstr(Arrays.copyOf(nonce, 10)), bstr(tail(nonce, 10)), end),
            tstr("timestamp"),
            uint(1_764_000_000_000L));
    // the COSE_Sign1 array, and the payload in chunks
    final byte[] document =
        concat(
            startArray,
            bstr(PROTECTED_HEADER),
            map(),
            concat(startBytes, bstr(Arrays.copyOf(payload, 50)), bstr(tail(payload, 50)), end),
            bstr(filled(96, 0x44)),
            end);
    assertThat(nonceOf(document)).isEqualTo(nonce);
  }

  private static byte[] tail(final byte[] bytes, final int from) {
    return Arrays.copyOfRange(bytes, from, bytes.length);
  }

  @Test
  void skipsOtherFieldsWhateverTheirType() {
    final byte[] payload =
        map(
            tstr("negative"),
            head(1, 34),
            tstr("half_float"),
            new byte[] {(byte) 0xf9, 0x3c, 0x00},
            tstr("double"),
            concat(new byte[] {(byte) 0xfb}, filled(8, 0x40)),
            tstr("true"),
            new byte[] {(byte) 0xf5},
            tstr("tagged"),
            concat(new byte[] {(byte) 0xc1}, uint(1_764_000_000L)),
            // a key that is not text
            uint(7),
            bstr(filled(2, 7)),
            // a field AWS might add
            tstr("future_field"),
            map(tstr("anything"), array(uint(1), tstr("x"))),
            tstr("nonce"),
            bstr(NONCE));
    assertThat(nonceOf(coseSign1(payload, true))).isEqualTo(NONCE);
  }

  @Test
  void aLongChainOfTagsDoesNotOverflowTheStack() {
    // 100,000 tags in front of one value: read, or refused, but no StackOverflowError
    final byte[] tags = filled(100_000, 0xc1);
    final byte[] payload = map(tstr("x"), concat(tags, uint(1)), tstr("nonce"), bstr(NONCE));
    // the parser keeps tags in a list, not on the stack: the chain is read
    assertThat(nonceOf(coseSign1(payload, true))).isEqualTo(NONCE);
  }

  @Test
  void nestingDeeperThan32IsRefused() {
    assertThat(AttestationDocument.parse(coseSign1(map(tstr("x"), nestedArrays(31)), true)).nonce())
        .isEmpty();
    assertThatThrownBy(
            () -> AttestationDocument.parse(coseSign1(map(tstr("x"), nestedArrays(32)), true)))
        .hasMessageMatching(
            "Cannot read the attestation document's payload at byte \\d+, in field x: .+");
  }

  private static byte[] nestedArrays(final int count) {
    byte[] nested = array();
    for (int i = 1; i < count; i++) {
      nested = array(nested);
    }
    return nested;
  }

  @Test
  void aTruncatedDocumentIsRefused() {
    final byte[] document = document(NONCE, USER_DATA);
    for (final int length : new int[] {0, 1, 10, document.length / 2, document.length - 1}) {
      assertRefused(Arrays.copyOf(document, length), "");
    }
    // a payload map, and the COSE_Sign1 array, without their final break
    assertRefused(
        coseSign1(concat(new byte[] {(byte) 0xbf}, tstr("nonce"), bstr(NONCE)), true), "payload");
    assertRefused(
        concat(
            new byte[] {(byte) 0x9f},
            bstr(PROTECTED_HEADER),
            map(),
            bstr(payload(NONCE, null)),
            bstr(new byte[96])),
        "");
    // a byte string of 2^64 - 1 bytes
    assertRefused(
        coseSign1(map(tstr("x"), concat(new byte[] {0x5b}, filled(8, 0xff))), true), "payload");
  }

  @Test
  void trailingBytesAreRefused() {
    final byte[] document = document(NONCE, USER_DATA);
    final String atTheEnd = "at byte " + document.length + ": trailing bytes";
    assertRefused(Arrays.copyOf(document, document.length + 1), atTheEnd);
    // a lone tag is no item, but a trailing byte all the same
    assertRefused(concat(document, new byte[] {(byte) 0xc1}), atTheEnd);
    final byte[] payload = payload(NONCE, USER_DATA);
    final String afterThePayload = "payload at byte " + payload.length + ": trailing bytes";
    assertRefused(coseSign1(concat(payload, new byte[] {0}), true), afterThePayload);
    assertRefused(coseSign1(concat(payload, new byte[] {(byte) 0xc1}), true), afterThePayload);
  }

  @Test
  void aDuplicateKeyIsRefused() {
    final byte[] payload =
        map(
            tstr("nonce"),
            bstr(NONCE),
            tstr("user_data"),
            bstr(USER_DATA),
            tstr("nonce"),
            bstr(NONCE));
    assertRefused(coseSign1(payload, true), "nonce");
  }

  @Test
  void otherStructuresAreRefused() {
    final byte[] payload = bstr(payload(NONCE, null));
    final byte[] signature = bstr(new byte[96]);
    assertRefused(map(), "it is not a COSE_Sign1 array");
    assertRefused(
        concat(new byte[] {(byte) 0xd8, 0x40}, coseSign1(payload(NONCE, USER_DATA), false)),
        "it has tag 64, not 18 (COSE_Sign1)");
    assertRefused(array(map(), map(), payload, signature), "the protected header is not");
    assertRefused(
        array(bstr(PROTECTED_HEADER), array(), payload, signature),
        "the unprotected header is not a map");
    assertRefused(
        array(bstr(PROTECTED_HEADER), map(), map(), signature), "the payload is not a byte string");
    assertRefused(
        array(bstr(PROTECTED_HEADER), map(), payload, tstr("sig")),
        "the signature is not a byte string");
    assertRefused(
        array(bstr(PROTECTED_HEADER), map(), payload), "the signature is not a byte string");
    assertRefused(
        array(bstr(PROTECTED_HEADER), map(), payload, signature, map()),
        "the COSE_Sign1 array has more than 4 items");
    assertRefused(coseSign1(array(), true), "payload at byte 0: it is not a map");
    assertRefused(coseSign1(map(tstr("nonce"), uint(1)), true), "nonce is not a byte string");
    // undefined is not null
    assertRefused(
        coseSign1(map(tstr("nonce"), new byte[] {(byte) 0xf7}), true),
        "nonce is not a byte string");
    assertRefused(
        coseSign1(map(tstr("user_data"), tstr("key")), true), "user_data is not a byte string");
    assertRefused(
        coseSign1(map(tstr("user_data"), new byte[] {(byte) 0xf7}), true),
        "user_data is not a byte string");
  }

  @Test
  void onlyTheCoseArrayMayCarryATagAndOnlyTag18() {
    final byte[] tag = {(byte) 0xc6};
    final byte[] payload = bstr(payload(NONCE, null));
    final byte[] signature = bstr(new byte[96]);
    final byte[] untagged = coseSign1(payload(NONCE, null), false);
    // another tag inside 18, or a second 18
    assertRefused(
        concat(new byte[] {(byte) 0xd2}, tag, untagged),
        "at byte 0: it has 2 tags, not one tag 18 (COSE_Sign1)");
    assertRefused(concat(new byte[] {(byte) 0xd2, (byte) 0xd2}, untagged), "it has 2 tags");
    assertRefused(
        array(concat(tag, bstr(PROTECTED_HEADER)), map(), payload, signature),
        "the protected header is tagged");
    assertRefused(
        array(bstr(PROTECTED_HEADER), concat(tag, map()), payload, signature),
        "the unprotected header is tagged");
    assertRefused(
        array(bstr(PROTECTED_HEADER), map(), concat(tag, payload), signature),
        "the payload is tagged");
    assertRefused(
        array(bstr(PROTECTED_HEADER), map(), payload, concat(tag, signature)),
        "the signature is tagged");
    assertRefused(
        coseSign1(concat(tag, payload(NONCE, null)), true), "payload at byte 0: it is tagged");
    assertRefused(coseSign1(map(tstr("nonce"), concat(tag, bstr(NONCE))), true), "nonce is tagged");
    assertRefused(
        coseSign1(map(tstr("nonce"), concat(tag, TestAttestationDocuments.NULL)), true),
        "nonce is tagged");
    assertRefused(
        coseSign1(map(tstr("user_data"), concat(tag, bstr(USER_DATA))), true),
        "user_data is tagged");
    // every key is read, the nonce's and the others'
    assertRefused(
        coseSign1(map(concat(tag, tstr("nonce")), bstr(NONCE)), true), "the key nonce is tagged");
    assertRefused(
        coseSign1(map(concat(tag, tstr("x")), uint(1), tstr("nonce"), bstr(NONCE)), true),
        "the key x is tagged");
    // a tag before the break of the payload map and of the COSE_Sign1 array; in the payload, bf,
    // the key in 6 bytes and the nonce in 34 put the tag at byte 41
    final byte[] start = {(byte) 0xbf};
    final byte[] end = {(byte) 0xff};
    assertRefused(
        coseSign1(concat(start, tstr("nonce"), bstr(NONCE), tag, end), true),
        "payload at byte 41: a tag before the end of the map");
    assertRefused(
        concat(
            new byte[] {(byte) 0x9f}, bstr(PROTECTED_HEADER), map(), payload, signature, tag, end),
        "a tag before the end of the COSE_Sign1 array");
  }

  @Test
  void tagsInWhatIsSkippedPassUnread() {
    final byte[] tagBeforeBreak = {(byte) 0x9f, 0x01, (byte) 0xc6, (byte) 0xff};
    final byte[] payload = map(tstr("x"), tagBeforeBreak, tstr("nonce"), bstr(NONCE));
    assertThat(nonceOf(coseSign1(payload, true))).isEqualTo(NONCE);
    final byte[] header = {(byte) 0xbf, (byte) 0xc6, (byte) 0xff};
    final byte[] document =
        array(bstr(PROTECTED_HEADER), header, bstr(payload(NONCE, null)), bstr(new byte[96]));
    assertThat(nonceOf(document)).isEqualTo(NONCE);
  }

  @Test
  void aRefusalNamesThePartTheByteAndTheField() {
    // payload: a1 65 "nonce" 63 "abc", so the value of nonce starts at byte 7 of the payload
    assertThatThrownBy(
            () -> AttestationDocument.parse(coseSign1(map(tstr("nonce"), tstr("abc")), true)))
        .hasMessage(
            "Cannot read the attestation document's payload at byte 7: nonce is not a byte string");
    // the parser's own refusal inside a field: a byte string of 2^64 - 1 bytes
    final byte[] tooLong = concat(new byte[] {0x5b}, filled(8, 0xff));
    assertThatThrownBy(() -> AttestationDocument.parse(coseSign1(map(tstr("x"), tooLong), true)))
        .hasMessageMatching(
            "Cannot read the attestation document's payload at byte \\d+, in field x: .+");
    // a key that cannot be read belongs to no field, not to the one before it
    final byte[] truncatedKey =
        concat(new byte[] {(byte) 0xa2}, tstr("name"), tstr("ok"), new byte[] {0x65, 'n', 'o'});
    assertThatThrownBy(() -> AttestationDocument.parse(coseSign1(truncatedKey, true)))
        .hasMessageStartingWith("Cannot read the attestation document's payload at byte ")
        .hasMessageNotContaining("in field");
  }

  @Test
  void aRefusalEscapesAndCutsWhatTheDocumentSupplies() {
    final byte[] key = tstr("x\n\u001b[2J");
    assertThatThrownBy(
            () -> AttestationDocument.parse(coseSign1(map(key, uint(1), key, uint(2)), true)))
        .hasMessageContaining("x\\u000a\\u001b[2J")
        .hasMessageNotContaining("\n")
        .hasMessageNotContaining("\u001b");
    final byte[] longKey = tstr("f".repeat(300));
    assertThatThrownBy(
            () ->
                AttestationDocument.parse(coseSign1(map(longKey, uint(1), longKey, uint(2)), true)))
        .hasMessageNotContaining("f".repeat(200));
    final byte[] tooLong = concat(new byte[] {0x5b}, filled(8, 0xff));
    assertThatThrownBy(() -> AttestationDocument.parse(coseSign1(map(longKey, tooLong), true)))
        .hasMessageContaining(", in field " + "f".repeat(64) + "...: ");
  }

  @Test
  void returnsCopies() {
    final AttestationDocument parsed = AttestationDocument.parse(document(NONCE, USER_DATA));
    parsed.nonce().orElseThrow()[0] = 0;
    parsed.userData().orElseThrow()[0] = 0;
    assertThat(parsed.nonce()).hasValueSatisfying(n -> assertThat(n).isEqualTo(NONCE));
    assertThat(parsed.userData()).hasValueSatisfying(u -> assertThat(u).isEqualTo(USER_DATA));
  }
}
