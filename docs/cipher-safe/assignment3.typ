// Cipher Safe: Assignment Report III (PDF signatures), Information Security (IUP), ITS.
// Two A4 pages maximum.

#let accent = rgb("#0f2787")
#let soft = rgb("#eef1fa")

#set document(title: "Cipher Safe: Assignment Report III")
#set page(paper: "a4", margin: (x: 1.8cm, top: 1.6cm, bottom: 1.6cm),
  footer: context [
    #set text(8pt, fill: luma(120))
    Cipher Safe · Information Security (IUP) · Report III #h(1fr) Page #counter(page).display() of 2
  ])
#set text(font: "New Computer Modern", size: 10pt, lang: "en")
#set par(justify: true, leading: 0.55em, spacing: 0.75em)
#set list(indent: 0.4em, spacing: 0.5em)
#set enum(indent: 0.4em, spacing: 0.5em)

#set heading(numbering: "1.")
#show heading.where(level: 1): it => block(above: 1em, below: 0.5em, width: 100%)[
  #set text(11.5pt, weight: "bold", fill: accent)
  #counter(heading).display(it.numbering) #it.body
  #v(-0.6em)
  #line(length: 100%, stroke: 0.6pt + accent)
]
#show heading.where(level: 2): it => block(above: 0.8em, below: 0.4em,
  text(10pt, weight: "bold", it.body))

#set table(stroke: 0.4pt + luma(170), inset: (x: 5pt, y: 3.5pt),
  fill: (_, y) => if y == 0 { accent } else if calc.even(y) { soft })
#show table: set text(9pt)
#show table: set par(justify: false)
#show table.cell.where(y: 0): set text(fill: white, weight: "bold")
#show raw: set text(size: 8.5pt)
#set figure(gap: 0.4em)
#show figure: set block(above: 0.7em, below: 0.8em, breakable: true)
#show figure.where(kind: table): set figure.caption(position: top)
#show figure.caption: set text(8.5pt, style: "italic")

// ---------------------------------------------------------------- Header
#grid(columns: (auto, 1fr), column-gutter: 1em, align: (horizon, left + horizon),
  image("Images/its-logo.svg", height: 1.6cm),
  [
    #text(15pt, weight: "bold", fill: accent)[Cipher Safe: Signed Medical Documents] \
    #text(10pt)[Assignment Report III · Information Security (IUP) · Institut Teknologi Sepuluh Nopember] \
    #text(9pt, fill: luma(80))[Lecturer: Baskoro Adi Pratomo, S.Kom., M.Kom., Ph.D. · December 2026]
  ],
)
#v(0.3em)
#block(fill: soft, inset: (x: 8pt, y: 5pt), radius: 3pt, width: 100%)[
  #set text(9pt)
  #grid(columns: (1fr, auto, 1.4em, 1fr, auto), row-gutter: 0.35em,
    [Justin Valentino], [5025241234], [], [Raymond Julius Pardosi], [5025241268],
    [Indra Wahyu Tirtayasa], [5025241108], [], [Denzel Daniels], [5025241228],
  )
]

// ---------------------------------------------------------------- 1
= Why signatures are needed, and who signs what
Since Report II a patient can share a lab result or referral letter with a
doctor. Encryption keeps it secret and the GCM tag shows our own copy was not
changed, but neither travels with the file: once the doctor downloads the PDF,
forwards it to a colleague or prints it, nothing shows whether it is still the
document the patient stored. A dose or a lab value changed by one digit could
lead to the wrong treatment.

*Who signs.* The owner of a record, normally the patient, signs their own PDFs
with their own private key: when uploading (_Digitally sign this PDF_) or later
from the record. The signature says: _this exact file was in this patient's
vault, unchanged, at this time_. *Who verifies.* The patient (to check their own
copy), the doctor who received it through a share, inside Cipher Safe, and
anyone else who gets the file, in a normal PDF reader, because the signature
is embedded in the PDF.

// ---------------------------------------------------------------- 2
= Design decisions

#figure(
  table(columns: (2.4cm, 4.2cm, 1fr), align: left,
    [Decision], [Choice], [Justification],
    [Signature format], [CMS `SignedData`, detached, `/SubFilter /adbe.pkcs7.detached` (ISO 32000-1), in a `/Sig` field],
      [The standard PDF signature format, so Adobe Acrobat and other readers can verify it without Cipher Safe (the bonus). The signature is embedded in the file, as required.],
    [What we wrote ourselves vs. libraries], [pyHanko only writes the signature field and a zero-filled `/Contents` placeholder, and finds it again. Our code (`core/signing.py`) does the rest],
      [The assignment allows libraries for PDF I/O, hashing and RSA, but the logic must be ours. We read the `/ByteRange`, hash the covered bytes (SHA-256), build the signed attributes and the CMS structure (asn1crypto only encodes DER), and on verification repeat and check every step.],
    [Algorithms], [SHA-256; RSA-3072, PKCS\#1 v1.5 signature over the signed attributes],
      [RSA PKCS\#1 v1.5 _signatures_ (unlike v1.5 encryption) have no known practical attack, and it is the scheme every PDF reader supports; RSA-PSS support in readers is uneven. 3072 bits gives about 128-bit security.],
    [Incremental update], [The signature is appended; the original bytes stay a prefix of the signed file],
      [Nothing in the original document is rewritten, so signing cannot damage it (tested). The `/ByteRange` covers the whole file except the signature itself.],
    [Key pair], [Separate `SIGNING` pair, generated on first use; private key encrypted with AES-256-GCM under a PBKDF2 key from the password],
      [Required: users without a key pair get one. Key separation from the `ENCRYPTION` pair of Report II. The private key is only decrypted in memory for one request.],
    [Certificate], [Self-signed X.509 v3, `CN=<username>, O=Cipher Safe`, 3 years, key usage _digital signature_ + _non-repudiation_, EKU _document signing_],
      [PDF signatures carry a certificate. No CA is available for a course project, so the owner's own certificate is the trust anchor; it can be downloaded and imported into a reader. The fingerprint is shown in the app to compare.],
    [Sign, then encrypt], [Signing decrypts the PDF in memory, signs it, then replaces all three encrypted copies (AES, DES, RC4)],
      [The stored copies stay encrypted as in Report I, and every copy holds the same signed file.],
    [Verification result], [`valid`, `modified`, `unknown_signer`, `invalid`, `unsigned`],
      ["The signature checks out" is not enough: the user must know whether the file was changed and whether the signer is the record's owner.],
  ),
  caption: [Design decisions for signing and verification.],
)

// ---------------------------------------------------------------- 3
= Analysis
A signature is only useful if a changed or forged file is always reported as
such, and if the reader understands what a _valid_ result does and does not
prove. We therefore tried each way to make a bad file look good, and checked
what our verifier says. Each row is an automated test (158 tests on sharing,
keys and signing pass); the OpenSSL test also checks the CMS independently of
our code.

#figure(
  table(columns: (3.5cm, 1fr, 2.6cm), align: (left, left, center),
    [Attack or mistake], [What the verifier checks], [Result],
    [One byte of the signed file changed], [SHA-256 of the `/ByteRange` bytes no longer equals `messageDigest`.], [`modified`],
    [Content appended after signing (a new page, a changed form)], [The `/ByteRange` no longer reaches the end of the file.], [`modified`],
    [Signature bytes forged or edited], [RSA verification of the signed attributes with the certificate's public key fails.], [`invalid`],
    [`/ByteRange` shifted to skip part of the file], [It must start at 0 and leave out exactly the hex `/Contents`.], [`invalid`],
    [Re-signed with another account's key], [The signature is valid, but the certificate is not one of the owner's.], [`unknown_signer`],
    [Signing an already signed or password-protected PDF], [Refused before anything is written.], [refused],
    [Owner rotates the signing key], [Old certificates are kept and still accepted for old signatures.], [`valid`],
    [The file is checked by a third party], [OpenSSL verifies the embedded CMS in our tests.], [verified],
  ),
  caption: [What happens when a signed PDF is attacked or misused.],
)

== What a valid signature does not prove
- *Not who wrote the document.* The patient signs a lab result the laboratory
  wrote. The signature proves it is unchanged since the patient stored it, not
  that the lab's values are genuine. A lab-issued signature would need the lab
  to sign with its own certificate.
- *Self-signed trust.* Outside Cipher Safe, a reader shows the signer as unknown
  until the patient's certificate is imported, and anyone can make a
  certificate with the same name. The reader must compare the fingerprint.
- *No revocation or trusted time.* There is no CRL or OCSP, so a stolen
  signing key cannot be revoked for outside readers, and `signingTime` comes
  from our server clock, not a timestamp authority.
- *Password = key.* The signing key is only as strong as the patient's password.

== Cost
#figure(
  table(columns: (1fr, auto, auto, auto), align: (left, right, right, right),
    [PDF], [Sign (ms)], [Verify (ms)], [Size added],
    [Small test PDF (614 B)], [3.8], [1.5], [9.0 KiB],
    [Report I PDF (232 KiB)], [7.9], [3.7], [10.6 KiB],
  ),
  caption: [`sign_pdf` / `verify_pdf` on our laptop (median of 15 runs, without the 148 ms PBKDF2 that unlocks the key), and bytes added.],
)

Signing costs milliseconds; the user mostly waits for the password-based key
derivation, which is the same cost as opening any record.

= AI usage and code
#grid(columns: (1fr, 6.2cm), column-gutter: 1em,
  [
    #set par(justify: false)
    We asked Gemini to review our signing plan before writing the code
    (https://gemini.google.com/app/e8571757c1c830cd). It pointed out that
    `ETSI.CAdES.detached` (PAdES) also requires a `signingCertificateV2`
    attribute, which our three signed attributes did not have. We followed its
    advice and used `/adbe.pkcs7.detached`, which ISO 32000-1 defines with
    exactly those attributes. It also warned that calling `private_key.sign()`
    could be seen as using a library for signing logic. We kept it: it is the
    RSA operation itself, which the assignment allows, and every step around
    it (byte range, hashing, signed attributes, CMS, verification) is our own
    code (Section 2).
  ],
  figure(box(clip: true, height: 5.1cm, image("Images/ai-task3.png", width: 100%)),
    caption: [Excerpt of the Gemini conversation.]),
)

Code: https://github.com/nittsuj/cipher-safe-backend and https://github.com/nittsuj/cipher-safe-frontend
