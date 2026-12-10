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

  private static void assertInvalid(final byte[] document, final String reason) {
    assertThatThrownBy(() -> AttestationDocument.parse(document))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessage("Cannot read the attestation document: " + reason);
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
  void nullFieldsAreEmpty() {
    final AttestationDocument parsed = AttestationDocument.parse(document(null, null));
    assertThat(parsed.nonce()).isEmpty();
    assertThat(parsed.userData()).isEmpty();
  }

  @Test
  void missingFieldsAreEmpty() {
    final byte[] payload = map(tstr("module_id"), tstr("i-0"), tstr("pcrs"), map());
    final AttestationDocument parsed = AttestationDocument.parse(coseSign1(payload, true));
    assertThat(parsed.nonce()).isEmpty();
    assertThat(parsed.userData()).isEmpty();
  }

  @Test
  void readsADefiniteLengthPayload() {
    final byte[] payload = map(tstr("user_data"), bstr(USER_DATA), tstr("nonce"), bstr(NONCE));
    final AttestationDocument parsed = AttestationDocument.parse(coseSign1(payload, false));
    assertThat(parsed.nonce()).hasValueSatisfying(n -> assertThat(n).isEqualTo(NONCE));
    assertThat(parsed.userData()).hasValueSatisfying(u -> assertThat(u).isEqualTo(USER_DATA));
  }

  @Test
  void readsADocumentFromANitroEnclave() throws IOException, GeneralSecurityException {
    // GET_EVIDENCE from an enclave in production mode on a Nitro instance, asked with this nonce
    final byte[] document;
    try (InputStream in = getClass().getResourceAsStream("nitro-attestation-document.cbor")) {
      document = in.readAllBytes();
    }
    final byte[] nonce =
        HexFormat.of().parseHex("a1f76ff47c16ffb6d923ea7f65012b8b598a784dc011a9c317e63d83fd436d61");

    final AttestationDocument parsed = AttestationDocument.parse(document);

    assertThat(parsed.nonce()).hasValueSatisfying(n -> assertThat(n).isEqualTo(nonce));
    // user_data: an EC P-256 SubjectPublicKeyInfo, the TLS key of the enclave build that made this
    // document; the enclave signer here sends no user_data
    final ECPublicKey key =
        (ECPublicKey)
            KeyFactory.getInstance("EC")
                .generatePublic(new X509EncodedKeySpec(parsed.userData().orElseThrow()));
    assertThat(key.getParams().getCurve().getField().getFieldSize()).isEqualTo(256);
  }

  @Test
  void readsIndefiniteLengthsAnywhere() {
    final byte[] start = {(byte) 0x9f};
    final byte[] startBytes = {0x5f};
    final byte[] startText = {0x7f};
    final byte[] end = {(byte) 0xff};
    final byte[] payload =
        indefiniteMap(
            tstr("cabundle"),
            concat(start, bstr(filled(3, 1)), bstr(filled(4, 2)), end),
            tstr("pcrs"),
            indefiniteMap(uint(0), bstr(filled(48, 0))),
            // the key "nonce" and its value, each in two chunks
            concat(startText, tstr("non"), tstr("ce"), end),
            concat(startBytes, bstr(Arrays.copyOf(NONCE, 10)), bstr(tail(NONCE, 10)), end),
            tstr("user_data"),
            bstr(USER_DATA));
    // the COSE_Sign1 array, and the payload in chunks
    final byte[] document =
        concat(
            start,
            bstr(new byte[] {(byte) 0xa1, 0x01, 0x38, 0x22}),
            map(),
            concat(startBytes, bstr(Arrays.copyOf(payload, 50)), bstr(tail(payload, 50)), end),
            bstr(filled(96, 0x44)),
            end);

    final AttestationDocument parsed = AttestationDocument.parse(document);

    assertThat(parsed.nonce()).hasValueSatisfying(n -> assertThat(n).isEqualTo(NONCE));
    assertThat(parsed.userData()).hasValueSatisfying(u -> assertThat(u).isEqualTo(USER_DATA));
  }

  private static byte[] tail(final byte[] bytes, final int from) {
    return Arrays.copyOfRange(bytes, from, bytes.length);
  }

  @Test
  void skipsAnyOtherItemAndKey() {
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
            tstr("undefined"),
            new byte[] {(byte) 0xf7},
            tstr("simple"),
            new byte[] {(byte) 0xf8, (byte) 0xff},
            // the smallest simple value in a following byte
            tstr("simple_32"),
            new byte[] {(byte) 0xf8, 0x20},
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
    assertThat(AttestationDocument.parse(coseSign1(payload, true)).nonce())
        .hasValueSatisfying(n -> assertThat(n).isEqualTo(NONCE));
  }

  @Test
  void textIsNotDecoded() {
    // a text string of two bytes, 0xc3 0x28, which are not UTF-8, as a key and as a value
    final byte[] malformed = {0x62, (byte) 0xc3, 0x28};
    final byte[] payload =
        map(
            malformed,
            bstr(filled(2, 1)),
            tstr("module_id"),
            malformed,
            // two keys a replacing decoder would make the same, and so a duplicate
            new byte[] {0x61, (byte) 0x80},
            uint(1),
            new byte[] {0x61, (byte) 0x81},
            uint(2),
            tstr("nonce"),
            bstr(NONCE));
    assertThat(AttestationDocument.parse(coseSign1(payload, true)).nonce())
        .hasValueSatisfying(n -> assertThat(n).isEqualTo(NONCE));
  }

  @Test
  void aMissingBreakIsTruncated() {
    final byte[] payload = concat(new byte[] {(byte) 0xbf}, tstr("nonce"), bstr(NONCE));
    assertInvalid(coseSign1(payload, true), "truncated");
    // the COSE_Sign1 array, after its four items
    final byte[] sign1 =
        concat(
            new byte[] {(byte) 0x9f},
            bstr(new byte[0]),
            map(),
            bstr(payload(NONCE, null)),
            bstr(new byte[96]));
    assertInvalid(sign1, "truncated");
  }

  @Test
  void aBreakWhereAnItemBelongsIsRefused() {
    assertInvalid(coseSign1(indefiniteMap(tstr("nonce")), true), "unexpected break");
    assertInvalid(coseSign1(map(tstr("x"), new byte[] {(byte) 0xff}), true), "unexpected break");
  }

  @Test
  void malformedCborIsRefused() {
    // additional information 28, which is reserved
    assertInvalid(coseSign1(map(tstr("x"), new byte[] {0x1c}), true), "malformed");
    // a simple value below 32 in a following byte
    assertInvalid(coseSign1(map(tstr("x"), new byte[] {(byte) 0xf8, 0x1f}), true), "malformed");
    // an integer of indefinite length
    assertInvalid(coseSign1(map(tstr("x"), new byte[] {0x1f}), true), "malformed");
    // a text chunk in an indefinite-length byte string
    final byte[] mixedChunks = concat(new byte[] {0x5f}, tstr("ab"), new byte[] {(byte) 0xff});
    assertInvalid(coseSign1(map(tstr("nonce"), mixedChunks), true), "malformed");
    // a chunk that is itself of indefinite length
    final byte[] nestedChunk = {0x5f, 0x5f, (byte) 0xff, (byte) 0xff};
    assertInvalid(coseSign1(map(tstr("x"), nestedChunk), true), "malformed");
  }

  @Test
  void aCountOrLengthPastTheInputIsTruncated() {
    final byte[] maxArgument = filled(8, 0xff);
    // a map of 2^64 - 1 entries, and a byte string of 2^64 - 1 bytes
    assertInvalid(coseSign1(concat(new byte[] {(byte) 0xbb}, maxArgument), true), "truncated");
    assertInvalid(
        coseSign1(map(tstr("x"), concat(new byte[] {0x5b}, maxArgument)), true), "truncated");
  }

  @Test
  void aTruncatedDocumentIsRefused() {
    final byte[] document = document(NONCE, USER_DATA);
    for (final int length : new int[] {0, 1, 10, document.length / 2, document.length - 1}) {
      assertInvalid(Arrays.copyOf(document, length), "truncated");
    }
  }

  @Test
  void trailingBytesAreRefused() {
    final byte[] document = document(NONCE, USER_DATA);
    assertInvalid(Arrays.copyOf(document, document.length + 1), "trailing bytes");
    final byte[] payload = concat(payload(NONCE, USER_DATA), new byte[] {0});
    assertInvalid(coseSign1(payload, true), "trailing bytes");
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
    assertInvalid(coseSign1(payload, true), "duplicate key");
    // also when one of them comes in chunks
    final byte[] chunkedKey =
        concat(new byte[] {0x7f}, tstr("non"), tstr("ce"), new byte[] {(byte) 0xff});
    assertInvalid(
        coseSign1(map(tstr("nonce"), bstr(NONCE), chunkedKey, bstr(NONCE)), true), "duplicate key");
  }

  @Test
  void otherStructuresAreRefused() {
    // a map, not an array
    assertInvalid(map(), "unexpected type");
    // another tag, around a document that is valid untagged
    assertInvalid(
        concat(new byte[] {(byte) 0xd8, 0x40}, coseSign1(payload(NONCE, USER_DATA), false)),
        "unexpected type");
    // an array of three, and one of five
    assertInvalid(array(bstr(new byte[0]), map(), bstr(payload(NONCE, null))), "unexpected type");
    assertInvalid(
        array(bstr(new byte[0]), map(), bstr(payload(NONCE, null)), bstr(new byte[96]), map()),
        "unexpected type");
    // an unprotected header that is not a map
    assertInvalid(
        array(bstr(new byte[0]), array(), bstr(payload(NONCE, null)), bstr(new byte[96])),
        "unexpected type");
    // a payload that is not a map
    assertInvalid(coseSign1(array(), true), "unexpected type");
    // a nonce that is a text string, user data that is an integer
    assertInvalid(coseSign1(map(tstr("nonce"), tstr("abc")), true), "unexpected type");
    assertInvalid(coseSign1(map(tstr("user_data"), uint(1)), true), "unexpected type");
  }

  @Test
  void nestingDeeperThan32IsRefused() {
    // the payload's values are at depth 1, so 32 arrays inside each other reach depth 32
    assertThat(AttestationDocument.parse(coseSign1(map(tstr("x"), nestedArrays(32)), true)).nonce())
        .isEmpty();
    assertInvalid(coseSign1(map(tstr("x"), nestedArrays(33)), true), "nested deeper than 32");
  }

  @Test
  void theCoseTagCountsTowardTheNestingLimit() {
    // 31 arrays inside each other in the unprotected header: depth 32 untagged, 33 tagged
    final byte[] sign1 =
        array(
            bstr(new byte[0]),
            map(uint(1), nestedArrays(31)),
            bstr(payload(NONCE, null)),
            bstr(new byte[96]));
    assertThat(AttestationDocument.parse(sign1).nonce()).isPresent();
    assertInvalid(concat(new byte[] {(byte) 0xd2}, sign1), "nested deeper than 32");
  }

  private static byte[] nestedArrays(final int count) {
    byte[] nested = array();
    for (int i = 1; i < count; i++) {
      nested = array(nested);
    }
    return nested;
  }

  @Test
  void returnsCopies() {
    final AttestationDocument parsed = AttestationDocument.parse(document(NONCE, USER_DATA));
    parsed.nonce().orElseThrow()[0] = 0;
    assertThat(parsed.nonce()).hasValueSatisfying(n -> assertThat(n).isEqualTo(NONCE));
  }
}
