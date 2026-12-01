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

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * What the enclave needs from a CMS EnvelopedData (RFC 5652) as AWS KMS returns it for a recipient:
 * the RSA-wrapped content key, the IV and the encrypted content. A JDK-only BER reader.
 *
 * <p>The structure it follows, as KMS sends it:
 *
 * <pre>
 * ContentInfo ::= SEQUENCE {
 *   contentType  OBJECT IDENTIFIER (id-envelopedData),
 *   content      [0] EXPLICIT EnvelopedData }
 * EnvelopedData ::= SEQUENCE {
 *   version              INTEGER,
 *   originatorInfo       [0] IMPLICIT OriginatorInfo OPTIONAL,    -- skipped
 *   recipientInfos       SET OF RecipientInfo,                    -- the first one is used
 *   encryptedContentInfo EncryptedContentInfo }
 * KeyTransRecipientInfo ::= SEQUENCE {
 *   version                INTEGER,
 *   rid                    ANY,
 *   keyEncryptionAlgorithm SEQUENCE { algorithm OBJECT IDENTIFIER (rsaesOaep), parameters ANY },
 *   encryptedKey           OCTET STRING }
 * EncryptedContentInfo ::= SEQUENCE {
 *   contentType                OBJECT IDENTIFIER,
 *   contentEncryptionAlgorithm SEQUENCE { algorithm OBJECT IDENTIFIER (aes-256-cbc),
 *                                         iv OCTET STRING (SIZE (16)) },
 *   encryptedContent           [0] IMPLICIT OCTET STRING }        -- or, in BER, OCTET STRING chunks
 * </pre>
 *
 * <p>Nothing in the message is authenticated (anyone with the RSA public key can build one), so the
 * reader refuses only what it cannot read safely or decrypt, and ignores versions, {@code rid},
 * OAEP parameters, inner content type, further recipients and trailing bytes.
 *
 * <p>Reader rules, for safety on input from the host: definite and indefinite lengths at every
 * level, indefinite only on constructed tags; no tag number above 30, no length-of-length above 4,
 * no element running past its parent. Only finding the end of an indefinite-length element
 * recurses, and it stops at a nesting of {@value #MAX_DEPTH} (the RSA-OAEP parameters reach 10 when
 * every element has an indefinite length).
 *
 * @param encryptedKey the content key, encrypted with the recipient's RSA key
 * @param iv the IV of the content
 * @param encryptedContent the content, encrypted with the content key
 */
@SuppressWarnings("ArrayRecordComponent")
record CmsEnvelopedData(byte[] encryptedKey, byte[] iv, byte[] encryptedContent) {
  private static final int MAX_DEPTH = 12;
  private static final int AES_IV_SIZE = 16;

  // identifier octets
  private static final int SEQUENCE = 0x30;
  private static final int SET = 0x31;
  private static final int OCTET_STRING = 0x04;
  private static final int OID = 0x06;
  private static final int CONTEXT_0_CONSTRUCTED = 0xa0;
  private static final int CONTEXT_0_PRIMITIVE = 0x80;
  private static final int CONSTRUCTED = 0x20;
  private static final int TAG_NUMBER_MASK = 0x1f;
  private static final int HIGH_TAG_NUMBER = 0x1f; // the tag number follows in more octets

  // length octets
  private static final int INDEFINITE_LENGTH = 0x80;
  private static final int LONG_FORM = 0x80; // the low bits count the octets of the length
  private static final int LONG_FORM_COUNT_MASK = 0x7f;
  private static final int MAX_LENGTH_OCTETS = 4;

  private static final byte[] OID_ENVELOPED_DATA = hex("2a864886f70d010703");
  private static final byte[] OID_RSAES_OAEP = hex("2a864886f70d010107");
  private static final byte[] OID_AES256_CBC = hex("60864801650304012a");

  /** The envelope cannot be read, or is not one that the enclave can decrypt. */
  static final class FormatException extends Exception {
    private static final long serialVersionUID = 1L;

    FormatException(final String message) {
      super(message);
    }
  }

  /** One BER element: its tag, its content {@code [start, end)} and the offset after it. */
  @SuppressWarnings("ArrayRecordComponent")
  private record Element(byte[] bytes, int tag, int start, int end, int after) {
    /** A cursor over the elements inside this one, which must be constructed. */
    Cursor children() {
      return new Cursor(bytes, start, end);
    }

    int length() {
      return end - start;
    }

    byte[] content() {
      return Arrays.copyOfRange(bytes, start, end);
    }

    boolean contentEquals(final byte[] expected) {
      return Arrays.equals(bytes, start, end, expected, 0, expected.length);
    }
  }

  /** Reads the elements in {@code bytes[start, limit)} one after the other. */
  private static final class Cursor {
    private final byte[] bytes;
    private final int limit;
    private int position;

    Cursor(final byte[] bytes, final int start, final int limit) {
      this.bytes = bytes;
      this.position = start;
      this.limit = limit;
    }

    boolean atEnd() {
      return position == limit;
    }

    /** The next element, whatever its tag. */
    Element next() throws FormatException {
      final Element element = elementAt(bytes, position, limit, 0);
      position = element.after();
      return element;
    }

    /** The next element, which must have {@code tag}. */
    Element next(final int tag) throws FormatException {
      final Element element = next();
      require(element.tag() == tag, "unexpected tag");
      return element;
    }

    /** A cursor over the inside of the next element, which must have {@code tag}. */
    Cursor enter(final int tag) throws FormatException {
      return next(tag).children();
    }

    /** Takes the next element as an object identifier that must be {@code oid}. */
    void expectOid(final byte[] oid, final String message) throws FormatException {
      require(next(OID).contentEquals(oid), message);
    }

    /** Moves past the next element if it has {@code tag}. */
    void skipOptional(final int tag) throws FormatException {
      if (!atEnd()) {
        final Element element = elementAt(bytes, position, limit, 0);
        if (element.tag() == tag) {
          position = element.after();
        }
      }
    }
  }

  static CmsEnvelopedData parse(final byte[] bytes) throws FormatException {
    final Cursor contentInfo = new Cursor(bytes, 0, bytes.length).enter(SEQUENCE);
    contentInfo.expectOid(OID_ENVELOPED_DATA, "not an EnvelopedData");
    final Cursor envelopedData = contentInfo.enter(CONTEXT_0_CONSTRUCTED).enter(SEQUENCE);
    envelopedData.next(); // version
    envelopedData.skipOptional(CONTEXT_0_CONSTRUCTED); // originatorInfo
    final byte[] encryptedKey = encryptedKey(envelopedData.enter(SET));

    final Cursor encryptedContentInfo = envelopedData.enter(SEQUENCE);
    encryptedContentInfo.next(); // contentType
    final byte[] iv = iv(encryptedContentInfo.enter(SEQUENCE));
    final byte[] encryptedContent = encryptedContent(encryptedContentInfo.next());
    return new CmsEnvelopedData(encryptedKey, iv, encryptedContent);
  }

  /** The encrypted key of the first RecipientInfo, which must be of the RSA-OAEP key transport. */
  private static byte[] encryptedKey(final Cursor recipientInfos) throws FormatException {
    final Cursor recipient = recipientInfos.enter(SEQUENCE);
    recipient.next(); // version
    recipient.next(); // rid
    recipient.enter(SEQUENCE).expectOid(OID_RSAES_OAEP, "key encryption is not RSA-OAEP");
    return recipient.next(OCTET_STRING).content();
  }

  /** The IV of the content encryption algorithm, which must be AES-256-CBC. */
  private static byte[] iv(final Cursor algorithm) throws FormatException {
    algorithm.expectOid(OID_AES256_CBC, "content cipher is not AES-256-CBC");
    final Element iv = algorithm.next(OCTET_STRING);
    require(iv.length() == AES_IV_SIZE, "iv must be 16 bytes");
    return iv.content();
  }

  /** The content, as one primitive element or, in BER, as chunks that are joined. */
  private static byte[] encryptedContent(final Element content) throws FormatException {
    if (content.tag() == CONTEXT_0_PRIMITIVE) {
      return content.content();
    }
    require(content.tag() == CONTEXT_0_CONSTRUCTED, "unexpected tag");
    final ByteArrayOutputStream joined = new ByteArrayOutputStream();
    final Cursor chunks = content.children();
    while (!chunks.atEnd()) {
      joined.writeBytes(chunks.next(OCTET_STRING).content());
    }
    return joined.toByteArray();
  }

  /** The element at {@code at}, whose bytes must lie inside {@code bytes[at, limit)}. */
  private static Element elementAt(
      final byte[] bytes, final int at, final int limit, final int depth) throws FormatException {
    require(at + 2 <= limit, "truncated");
    final int tag = bytes[at] & 0xff;
    require((tag & TAG_NUMBER_MASK) != HIGH_TAG_NUMBER, "tag number above 30");
    final int first = bytes[at + 1] & 0xff;
    if (first == INDEFINITE_LENGTH) {
      require((tag & CONSTRUCTED) != 0, "indefinite length on a primitive");
      final int start = at + 2;
      final int end = endOfContents(bytes, start, limit, depth + 1);
      return new Element(bytes, tag, start, end, end + 2);
    }
    final int lengthOctets = first < LONG_FORM ? 0 : first & LONG_FORM_COUNT_MASK;
    require(lengthOctets <= MAX_LENGTH_OCTETS && at + 2 + lengthOctets <= limit, "length");
    final long length = lengthOctets == 0 ? first : readLength(bytes, at + 2, lengthOctets);
    final int start = at + 2 + lengthOctets;
    require(length <= limit - start, "element runs past its parent");
    return new Element(bytes, tag, start, start + (int) length, start + (int) length);
  }

  /** The big-endian number in {@code count} octets from {@code from}. */
  private static long readLength(final byte[] bytes, final int from, final int count) {
    long length = 0;
    for (int i = 0; i < count; i++) {
      length = (length << 8) | (bytes[from + i] & 0xff);
    }
    return length;
  }

  /**
   * The offset of the end-of-contents marker that closes the elements starting at {@code start}.
   */
  private static int endOfContents(
      final byte[] bytes, final int start, final int limit, final int depth)
      throws FormatException {
    require(depth <= MAX_DEPTH, "nesting too deep");
    int at = start;
    while (true) {
      require(at + 2 <= limit, "missing end-of-contents");
      if (bytes[at] == 0 && bytes[at + 1] == 0) {
        return at;
      }
      at = elementAt(bytes, at, limit, depth).after();
    }
  }

  private static void require(final boolean condition, final String message)
      throws FormatException {
    if (!condition) {
      throw new FormatException(message);
    }
  }

  private static byte[] hex(final String value) {
    return HexFormat.of().parseHex(value);
  }
}
