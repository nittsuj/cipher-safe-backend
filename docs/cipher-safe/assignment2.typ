// Cipher Safe: Assignment Report II (data sharing), Information Security (IUP), ITS.
// Two A4 pages maximum.

#let accent = rgb("#0f2787")
#let soft = rgb("#eef1fa")

#set document(title: "Cipher Safe: Assignment Report II")
#set page(paper: "a4", margin: (x: 1.8cm, top: 1.6cm, bottom: 1.6cm),
  footer: context [
    #set text(8pt, fill: luma(120))
    Cipher Safe · Information Security (IUP) · Report II #h(1fr) Page #counter(page).display() of 2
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
    #text(15pt, weight: "bold", fill: accent)[Cipher Safe: Sharing Records with a Doctor] \
    #text(10pt)[Assignment Report II · Information Security (IUP) · Institut Teknologi Sepuluh Nopember] \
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
= Why sharing is needed
In Report I the vault was readable only by its owner. But the point of carrying
a medical history is to show it to the next doctor: a referral letter for the
specialist, last month's lab results for the GP, a KTP and BPJS card for
registration. Today this happens by forwarding photos over WhatsApp, which
leaves a permanent, unencrypted copy on the doctor's phone. Cipher Safe now has
a second kind of account, *doctor*, and any account can ask any other for data.

*How it is used.* (1) The doctor sends a request naming the patient's username,
with an optional message and a hint (ID cards, documents, videos or the
profile). File names are encrypted, so the doctor cannot pick a file. (2) The
patient chooses which records to share and for how long (1 hour to 1 week). (3)
The app shows one *key envelope* per record; the patient sends it to the doctor
over WhatsApp or email, outside the app. (4) The doctor pastes it in and can
open the record until the period ends or the patient stops sharing.

// ---------------------------------------------------------------- 2
= Design decisions

#figure(
  table(columns: (2.4cm, 4.2cm, 1fr), align: left,
    [Decision], [Choice], [Justification],
    [Who generates the key], [The owner, who received the request: approving makes one random AES-256 key per shared item],
      [As the assignment requires, the key is created by the receiver's action and needs the receiver's password. One key per item means each record can expire or be revoked on its own, and a leaked key opens one record, not the whole share.],
    [What is encrypted with it], [A separate copy of the record, AES-256-GCM, associated data `request:item:kind`],
      [The owner's own copies are encrypted with keys derived from the owner's password and must never be exposed. A separate copy can be deleted on revocation without touching the original. GCM detects tampering, and the associated data stops a copy being swapped to another item.],
    [Asymmetric protection in transit], [RSA-3072, OAEP with SHA-256. Envelope: \ `CSK1.<req>.<item>.` \ `<base64url>`],
      [Hybrid encryption: RSA only encrypts the 32-byte key, the record itself uses AES. 3072 bits gives about 128-bit security (NIST SP 800-57). OAEP is the standard padding for encryption; PKCS\#1 v1.5 encryption has padding-oracle attacks. Because only the doctor's private key opens it, the WhatsApp or email channel does not have to be secret.],
    [Requester key pair], [Created automatically after first sign-in; private key stored as PKCS\#8 under AES-256-GCM with a key from PBKDF2 of the password (600,000 rounds)],
      [A request can only be approved if the doctor already has a public key. The server never stores the private key in plain form, so a database leak does not open any envelope. Associated data `keypair:<user>:<purpose>` stops a stored key being moved to another user.],
    [Separate key pairs per purpose], [`ENCRYPTION` for sharing, `SIGNING` for Report III],
      [Key separation: a key that decrypts should not also sign.],
    [Storing the item key], [Encrypted for the owner (password-derived key, AES-GCM); after redeeming, also for the doctor. The envelope is kept only encrypted for the owner, plus its SHA-256],
      [The assignment requires secure storage. No key or envelope is ever in the database in the clear (tested). The owner can show the same envelope again if the message was lost. The hash lets the server reject a wrong envelope before any RSA work.],
    [Checking the envelope], [Fingerprint of the doctor's public key shown next to the envelope],
      [If an attacker could swap the doctor's public key, the patient would encrypt for the attacker. Comparing the first and last groups of the fingerprint with what the doctor sees under _My keys_ catches that.],
    [Ending access], [Expiry (default 24 h) + revoke at any time; both delete the copy and its keys. `purge_expired_grants` cleans up],
      [Medical data should be shared for one appointment, not forever. Deleting the key makes the copy unreadable even from a backup of the files.],
  ),
  caption: [Design decisions for sharing.],
)

// ---------------------------------------------------------------- 3
= Analysis
For a patient the important question is: once a record leaves their vault,
who else could read or change it, and can they take it back? We therefore went
through what can go wrong at each step and checked whether the design stops it.
Every row is covered by an automated test (158 tests on sharing, keys and
signing pass).

#figure(
  table(columns: (3.5cm, 1fr, 1.3cm), align: (left, left, center),
    [What could go wrong], [What the design does], [Holds?],
    [The envelope is read on WhatsApp or in an email inbox], [It is RSA-OAEP ciphertext for the doctor's key, and that key is only usable with the doctor's password. A copy is useless to anyone else.], [Yes],
    [Someone else pastes a stolen envelope], [Redeeming checks the account is the requester of that request; the owner and outsiders are refused.], [Yes],
    [A modified or wrong envelope is pasted], [Its request and item ids, then its SHA-256, are checked before RSA; then GCM verifies the record. Tampering is refused (403).], [Yes],
    [The database or file storage leaks], [Copies are AES-GCM; their keys are wrapped with password-derived keys or RSA; private keys are wrapped too. Nothing is stored in the clear.], [Yes],
    [The doctor asks for everything], [The patient picks single records; names stay encrypted, so a request reveals nothing about what exists.], [Yes],
    [Request spam or envelope guessing], [One pending request per pair; request and redeem endpoints are rate-limited.], [Yes],
    [The patient changes their mind], [Revoke deletes the copy and keys at once; after expiry every item endpoint returns 404.], [Partly],
    [The server itself is compromised], [Crypto runs on the server, so it sees the item key and the plaintext while approving and opening. The design protects data at rest, not against the server operator.], [No],
    [The doctor's public key is replaced], [Only detected if the patient compares fingerprints with the doctor; the app does not enforce it.], [Partly],
  ),
  caption: [What could go wrong when a record is shared.],
)

*Revocation is not deletion.* Revoking stops future access, but a doctor who
already opened a record could have saved it. No access control can undo that;
we reduce the risk with short default periods and an access counter the
patient can see.

== Cost of sharing
#figure(
  table(columns: (1fr, auto, 1fr, auto), align: (left, right, left, right),
    [Operation], [ms], [Operation], [ms],
    [RSA-3072 key pair (once per user)], [140], [AES-GCM copy, 4 MiB], [2.6],
    [Unlock private key (PBKDF2)], [148], [AES-GCM copy, 32 MiB video], [15.6],
    [RSA-OAEP wrap item key], [0.1], [RSA-OAEP unwrap item key], [2.1],
  ),
  caption: [Time per operation on our laptop (median of 15 runs; key generation 10 runs, range 54–428 ms because prime search is random).],
)

Sharing a 32 MiB video costs about 16 ms of AES but only 0.1 ms of RSA, because
RSA only touches the 32-byte key. That is why we use hybrid encryption. The
largest cost is the 148 ms PBKDF2 that unlocks a private key, paid once when the
doctor redeems; after that the item key is stored for them.

= AI usage and code
We used an AI assistant to draft the process documentation (`BPMN.md`: participants, a Mermaid process diagram, request states, business rules and exceptions), and checked it against our implementation before using it.

#figure(image("Images/ai-task2.png", width: 55%), caption: [Excerpt of the AI conversation for Assignment II.])

Code: https://github.com/nittsuj/cipher-safe-backend and https://github.com/nittsuj/cipher-safe-frontend
