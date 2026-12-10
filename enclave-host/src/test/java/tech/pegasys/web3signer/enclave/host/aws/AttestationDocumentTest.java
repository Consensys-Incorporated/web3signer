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
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.indefiniteMap;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.map;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.payload;
import static tech.pegasys.web3signer.enclave.host.aws.TestAttestationDocuments.tstr;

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
  void anIndefiniteLengthOutsideThePayloadMapIsRefused() {
    final byte[] indefiniteArray =
        concat(new byte[] {(byte) 0x9f}, bstr(filled(3, 1)), new byte[] {(byte) 0xff});
    assertInvalid(
        coseSign1(map(tstr("cabundle"), indefiniteArray, tstr("nonce"), bstr(NONCE)), true),
        "indefinite length");
    assertInvalid(
        coseSign1(indefiniteMap(tstr("pcrs"), indefiniteMap(), tstr("nonce"), bstr(NONCE)), true),
        "indefinite length");
    final byte[] indefiniteString =
        concat(new byte[] {0x5f}, bstr(NONCE), new byte[] {(byte) 0xff});
    assertInvalid(coseSign1(map(tstr("nonce"), indefiniteString), true), "indefinite length");
    final byte[] indefiniteSign1 =
        concat(
            new byte[] {(byte) 0x9f},
            bstr(new byte[0]),
            map(),
            bstr(payload(NONCE, USER_DATA)),
            bstr(filled(96, 0x44)),
            new byte[] {(byte) 0xff});
    assertInvalid(indefiniteSign1, "indefinite length");
  }

  @Test
  void aPayloadMapWithoutItsBreakIsTruncated() {
    final byte[] payload = concat(new byte[] {(byte) 0xbf}, tstr("nonce"), bstr(NONCE));
    assertInvalid(coseSign1(payload, true), "truncated");
  }

  @Test
  void aBreakWhereAValueBelongsIsRefused() {
    assertInvalid(coseSign1(indefiniteMap(tstr("nonce")), true), "indefinite length");
    assertInvalid(coseSign1(map(tstr("x"), new byte[] {(byte) 0xff}), true), "indefinite length");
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
  }

  @Test
  void malformedUtf8IsRefused() {
    // a text string of two bytes, 0xc3 0x28, which are not UTF-8
    final byte[] malformed = {0x62, (byte) 0xc3, 0x28};
    // as a key, and as a value that the reader skips
    assertInvalid(coseSign1(map(malformed, bstr(NONCE)), true), "malformed UTF-8");
    assertInvalid(
        coseSign1(map(tstr("module_id"), malformed, tstr("nonce"), bstr(NONCE)), true),
        "malformed UTF-8");
  }

  @Test
  void otherStructuresAreRefused() {
    // a map, not an array
    assertInvalid(map(), "unexpected type");
    // another tag, around a document that is valid untagged
    assertInvalid(
        concat(new byte[] {(byte) 0xd8, 0x40}, coseSign1(payload(NONCE, USER_DATA), false)),
        "unexpected type");
    // an array of three
    assertInvalid(array(bstr(new byte[0]), map(), bstr(payload(NONCE, null))), "unexpected type");
    // a payload that is not a map
    assertInvalid(coseSign1(array(), true), "unexpected type");
    // a nonce that is a text string
    assertInvalid(coseSign1(map(tstr("nonce"), tstr("abc")), true), "unexpected type");
    // a negative integer, which attestation documents do not use
    assertInvalid(coseSign1(map(tstr("x"), new byte[] {0x20}), true), "unexpected type");
  }

  @Test
  void nestingDeeperThanEightIsRefused() {
    // the payload's values are at depth 1, so 8 arrays inside each other reach depth 8
    assertThat(AttestationDocument.parse(coseSign1(map(tstr("x"), nestedArrays(8)), true)).nonce())
        .isEmpty();
    assertInvalid(coseSign1(map(tstr("x"), nestedArrays(9)), true), "nested deeper than 8");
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
