# MPCoMPC lab on AWS (OpenTofu)

Builds the test network for the MPC Outlook add-in: one VPC with six small Ubuntu 24.04 servers
that set themselves up on first boot. MPC works in **both directions** between `green.mpc` (alice)
and `blue.mpc` (bob). Each chunk passes through **two linked relays**: relay-a with relay-c, and
relay-b with relay-d.

```
                         chunk 1:  relay-a ◄────► relay-c
alice@green.mpc                   (provider A)   (provider C)                      bob@blue.mpc
  mail.green.mpc  ◄──────►                                         ◄──────►  mail.blue.mpc
  (mta-sender)               chunk 2:  relay-b ◄────► relay-d                  (mx-recipient)
                                  (provider B)   (provider D)
```

Each mail domain publishes its **own** entry relays as SRV records. Chunk n of a message enters
at the destination's n-th relay, which hands it to its linked partner, which delivers it:

| SRV record | Target | Priority |
|---|---|---|
| `_mpc1._tcp.blue.mpc` | `relay.provider-a.test` | 10 |
| `_mpc2._tcp.blue.mpc` | `relay.provider-b.test` | 11 |
| `_mpc1._tcp.green.mpc` | `relay.provider-c.test` | 10 |
| `_mpc2._tcp.green.mpc` | `relay.provider-d.test` | 11 |

| Direction | Chunk 1 | Chunk 2 |
|---|---|---|
| alice → bob (`blue.mpc`) | relay-a → relay-c → `mail.blue.mpc` | relay-b → relay-d → `mail.blue.mpc` |
| bob → alice (`green.mpc`) | relay-c → relay-a → `mail.green.mpc` | relay-d → relay-b → `mail.green.mpc` |

| Server | Name | Address | Role |
|---|---|---|---|
| `mta-sender` | `mail.green.mpc` | 10.20.1.10 | green.mpc mail server (alice) + DNS for green.mpc |
| `mx-recipient` | `mail.blue.mpc` | 10.20.4.10 | blue.mpc mail server (bob) + DNS for blue.mpc |
| `relay-a` | `relay.provider-a.test` | 10.20.2.10 | entry relay for blue.mpc; linked to relay-c |
| `relay-b` | `relay.provider-b.test` | 10.20.3.10 | entry relay for blue.mpc; linked to relay-d |
| `relay-c` | `relay.provider-c.test` | 10.20.5.10 | entry relay for green.mpc; linked to relay-a |
| `relay-d` | `relay.provider-d.test` | 10.20.6.10 | entry relay for green.mpc; linked to relay-b |

How the pieces fit:

- **DNS** (dnsmasq on **both** mail servers): each mail server is the DNS server for its own
  domain. `mail.green.mpc` holds green.mpc's A, MX and SRV records; `mail.blue.mpc` holds
  blue.mpc's. Each also carries the relay names (`relay.provider-*.test`) and forwards questions
  about the other mail domain to that domain's DNS server, as a resolver follows a delegation. So
  either server can answer for both domains, but each domain's records live only on its own
  server. All six servers list both DNS servers. To change which relays a domain uses, edit
  `mpc_srv` in `main.tf`; to change which relays are linked, edit `relay_links`.
- **Mail servers** (Postfix + Dovecot): both apply your X-MPC-Via rule from
  `postfix-3.6.4/etc/postfix/header_checks` to mail their user **submits** from Outlook (port 587).
  This uses a separate Postfix cleanup service, `mpccleanup`, which only the submission service
  uses. Chunks **arriving** from the relays on port 25 skip the rule and are delivered to the
  mailbox. If they didn't, they would be sent straight back out in a loop.
- **Relays** (Postfix only): each has a transport table (`/etc/postfix/transport`) that sends mail
  for the domains it's an entry relay of to its linked partner. Mail for any other domain goes to
  that domain's MX. No relay applies the X-MPC-Via rule.

Your laptop can reach only ports 587, 993 and 53 on the two mail servers, and only from
`admin_cidr`. Mail between the servers stays on private addresses inside the VPC.

**About the domain names:** `.mpc` isn't a real top-level domain, so `green.mpc` and `blue.mpc`
exist only in the lab's two DNS servers. Neither ever forwards a lab name to the internet, and the
servers send every lookup for lab names to the lab DNS servers. To use other names, change the two
`domain` / `fqdn` pairs in `main.tf`; the DNS records and outputs follow automatically.

## Before you start

- [OpenTofu](https://opentofu.org/docs/intro/install/) 1.6 or later.
- The AWS CLI signed in to your account (`aws sts get-caller-identity` works).
- In `terraform.tfvars`, set `region` to the region where your account allows EC2
  (`ap-southeast-2` for yours) and set `admin_cidr` to your laptop's public IP address plus `/32`.

## Create or update the lab

```powershell
tofu plan
tofu apply
```

The servers need **3–5 minutes** after `apply` to finish setting themselves up. Each writes
`/var/lib/mpc-lab/ready` when done; the log is in `/var/log/cloud-init-output.log`.

When you change the lab design, `apply` **replaces** every server whose setup changed, and their
mailboxes are lost. The two mail servers keep their public IP addresses (Elastic IPs) and the
passwords stay the same. (Adding the sender checks below changes every server's setup, so the
first `apply` after it replaces all six. Users added with `New-LabMailUser.ps1` must be added
again.)

## Check it works

From your laptop, each domain's own DNS server should return both of its SRV records:

```powershell
tofu output -raw check_srv_records | Invoke-Expression
```

green.mpc is asked at `mail.green.mpc` (→ `relay.provider-c.test` priority 10,
`relay.provider-d.test` priority 11), and blue.mpc at `mail.blue.mpc` (→ `relay.provider-a.test`
10, `relay.provider-b.test` 11).

`tofu output mpc_routes` shows the path each chunk takes.

## Set up Outlook (2013)

1. Add the line from `tofu output -raw addin_settings_ini` (`DnsServers=<green IP>, <blue IP>`) to
   `%APPDATA%\MpcOutlookAddIn\settings.ini`, then restart Outlook. The add-in asks the first
   server, and the second only if the first doesn't answer; either one answers for both domains.
2. Add both accounts with **File → Add Account → Manual setup or additional server types → POP or
   IMAP**. `tofu output outlook_sender_account` / `outlook_recipient_account` give the details
   (`alice@green.mpc`, `bob@blue.mpc`), and `tofu output -raw alice_password` / `bob_password`
   give the passwords.
   - User name is just `alice` or `bob`.
   - **More Settings → Outgoing Server**: tick *My outgoing server requires authentication*.
   - **More Settings → Advanced**: IMAP **993 / SSL**, SMTP **587 / TLS**.
   - Accept the certificate warnings.
3. If the accounts already exist from an earlier version of the lab, just change their **Email
   Address** (**File → Account Settings → Change**). The servers and user names stay the same.
4. Automatic rejoining watches only the **default** account's Inbox. For the other account, click
   **Rejoin MPC Chunks** in its Inbox.

## Add more mail users

Besides alice and bob, you can add accounts on either mail server from your own computer.
[`utils\mpc-lab-mail-users\New-LabMailUser.ps1`](../../utils/mpc-lab-mail-users) runs
`add-mail-user.sh` from the same folder on the server through Systems Manager (no SSH), then prints
the Outlook settings:

```powershell
cd utils\mpc-lab-mail-users
.\New-LabMailUser.ps1 -Domain blue.mpc  -UserName carol -Region ap-southeast-2
.\New-LabMailUser.ps1 -Domain green.mpc -UserName dave  -Password 'Lab-Pass-2026' -Region ap-southeast-2
.\New-LabMailUser.ps1 -Domain blue.mpc  -UserName carol -ResetPassword -Region ap-southeast-2
```

- `-Region` is the `region` from your `terraform.tfvars`. Without `-Password`, a password is
  generated. `-NamePrefix` and `-AwsProfile` cover a non-default `name_prefix` or AWS CLI profile.
- If PowerShell refuses to run the script, run it with
  `powershell -ExecutionPolicy Bypass -File .\New-LabMailUser.ps1 ...` instead.
- Accounts are Linux users with no login shell, like alice and bob. Mail to `carol@blue.mpc` is
  delivered to `~carol/Maildir` straight away, including MPC chunks from the other domain.
- The password travels in the Run Command, so it shows in that command's history in the Systems
  Manager console. Don't use a real password.
- Accounts live on the instances, so `tofu destroy` (or any change that replaces the mail servers)
  removes them. Run the script again afterwards.
- Without the AWS CLI, connect to the server (EC2 console → instance → **Connect → Session
  Manager**), copy `add-mail-user.sh` there, and run `sudo sh add-mail-user.sh carol`.

## Verify the path a chunk took

Open a chunk in Outlook, go to **File → Properties**, and read the `Received:` lines in the
**Internet headers** from the bottom up. For chunk 1 from alice to bob there are four hops:

```
by mail.blue.mpc             from relay.provider-c.test [10.20.5.10]
by relay.provider-c.test from relay.provider-a.test [10.20.2.10]
by relay.provider-a.test from mail.green.mpc [10.20.1.10]
by mail.green.mpc          from your laptop (ESMTPSA = alice logged in)
```

From bob to alice, chunk 1 shows relay-c first, then relay-a. `tofu output mpc_routes` lists all
four routes. On any server (EC2 console → instance → **Connect → Session Manager**), run
`sudo -i`, then `grep -E 'relay=|status=' /var/log/mail.log | tail`.

| Server | alice → bob | bob → alice |
|---|---|---|
| `mta-sender` / `mx-recipient` (sending side) | `relay=relay.provider-a.test[10.20.2.10]` and `relay=relay.provider-b.test[10.20.3.10]` | `relay=relay.provider-c.test[10.20.5.10]` and `relay=relay.provider-d.test[10.20.6.10]` |
| entry relay | relay-a → `relay=relay.provider-c.test`, relay-b → `relay=relay.provider-d.test` | relay-c → `relay=relay.provider-a.test`, relay-d → `relay=relay.provider-b.test` |
| partner relay | relay-c / relay-d → `relay=mail.blue.mpc[10.20.4.10]` | relay-a / relay-b → `relay=mail.green.mpc[10.20.1.10]` |
| receiving mail server | `to=<bob@blue.mpc>, relay=local … delivered to maildir` | `to=<alice@green.mpc>, relay=local …` |

## Sender checks (stage 1)

Stage 1 of malware detection: checks on *who sent* a chunk, not on its contents, so no MPC is
needed. Each chunk is checked where it enters the recipient's MPC providers (relay-a/b for mail to
blue.mpc, relay-c/d for mail to green.mpc), and the Outlook add-in rejoins a message only when
every chunk passed (its `RequireSenderChecks` setting).

| Server | Adds | Checks | Action |
|---|---|---|---|
| DNS (each mail domain) | SPF `v=spf1 ip4:<its mail server> -all`, DKIM key at `mpc._domainkey.<domain>`, DMARC `v=DMARC1; p=reject; adkim=s; aspf=r` | — | — |
| Sending mail server (port 587) | a DKIM signature (OpenDKIM), also over `X-MPC-Via/-ID/-Chunk/-Scheme` | the logged-in user owns the MAIL FROM address, and the From: header is that address (`mpc-fromcheck`) | refuses a MAIL FROM the user doesn't own (553), and a From: that isn't the MAIL FROM (553), before signing |
| Recipient's entry relays (port 25) | `Authentication-Results: relay.provider-x.test; spf=… dkim=… dmarc=…` | blocklist (`blocked_cidrs`), DKIM (OpenDKIM), SPF and DMARC (OpenDMARC) | refuses blocklisted clients. First **removes every `Authentication-Results` line in the chunk**, so the sender can't write its own results; then checks, **tags** and passes the chunk on. Holds mail if a checker is down |
| Partner relays (second hop, port 2525) | — | nothing: only the relays may use this port | passes the chunk on with the entry relay's results, to the recipient's mail server on port 2525 |
| Recipient's mail server | — | — | on **port 2525** (relays only): keeps only the `Authentication-Results` of its own domain's entry relays. On **port 25** (any other server): removes them all, so a server that sends chunks straight here, past the relays, can't bring "pass" results; then checks DKIM, SPF and DMARC itself and adds `Authentication-Results: mail.<domain>; …` (it tags, for ordinary mail; the add-in doesn't use these) |
| Outlook add-in | — | for each chunk, the results from the relay in its `X-MPC-Via`: `spf=pass`, `dkim=pass` from the From: domain and `dmarc=pass`, and no other SPF, DKIM or DMARC result; the From: address is the envelope sender (`Return-Path`); all chunks have the same From: | rejoins only if all pass; otherwise lists the message under "failed the sender checks" |

The relays tag rather than reject: if relay-a rejected chunk 1 and relay-b accepted chunk 2, bob
would be left with half a message. The add-in makes one decision for the whole message.

**Check the records** from your laptop:

```powershell
tofu output -raw check_sender_records | Invoke-Expression
```

**See the results** on a chunk: in Outlook, **File → Properties → Internet headers**. A chunk to
bob that passed carries three lines from its entry relay:

```
Authentication-Results: relay.provider-a.test; dmarc=pass (p=reject dis=none) header.from=green.mpc
Authentication-Results: relay.provider-a.test; dkim=pass (2048-bit key; unprotected) header.d=green.mpc ...
Authentication-Results: relay.provider-a.test; spf=pass smtp.mailfrom=green.mpc
```

**Send a forged message** from the wrong server: on `mx-recipient` (Session Manager, `sudo -i`),
send "alice's" mail straight to blue.mpc's entry relay, unsigned:

```bash
swaks --server relay.provider-a.test --from alice@green.mpc --to bob@blue.mpc \
      --header "From: Alice <alice@green.mpc>" --header "Subject: forged"
```

bob receives it with `spf=fail`, `dkim=none` and `dmarc=fail` from relay-a. (It isn't an MPC
chunk, so the add-in doesn't rejoin it; a forged chunk would be listed under "failed the sender
checks".)

**Block a server**: add `blocked_cidrs = ["10.20.4.10/32"]` to `terraform.tfvars` and run
`tofu apply` (this replaces the relays). Mail from mail.blue.mpc is then refused at the relays
with `554 5.7.1 … Listed on the MPC lab blocklist`, and bob gets a bounce for alice-bound mail.

**On a server**, the checks log to `/var/log/mail.log` (`grep -E 'opendkim|opendmarc|mpc-fromcheck'`);
`systemctl status opendkim opendmarc` shows the checkers, and on a mail server
`systemctl status mpc-fromcheck` the From: check.

## Malware checks (stages 2–5 and 9)

A mail domain's two entry relays (relay-a and relay-b for mail to blue.mpc) each hold one share
of every chunk, so they are the pair that checks the attachments and the links in the body
together, in MPC, without either seeing them:

```
alice ──► relay-a  (role A, chunk 1) ──► relay-c ──► mail.blue.mpc ──► Outlook add-in
            ▲  port 2600: mpc-check ("have", "start", "confirm", verdict)
            │  port 2601: MP-SPDZ (relay-a is party 0, relay-b party 1)
            ▼
alice ──► relay-b  (role B, chunk 2) ──► relay-d ──► mail.blue.mpc
```

What runs, for every attachment (the plan is in the strategy doc's "Stages 2–4 plan" tab):

- **Stage 2, file family** from the magic number: Windows/Linux/Mac programs, shortcuts (.lnk),
  ZIP (and so docx, xlsx, pptx, jar, odt), old Office (OLE), PDF (anywhere in the first 1,024
  bytes), RAR, 7z, gzip, CAB, RTF, OneNote, ISO images, scripts (`#!`), images.
- **Stage 3, extension** (the last 8 bytes of the name, any case) against the family; blocked
  extensions (.exe, .js, .iso, …); a trailing dot or space.
- **Stage 4, inside ZIP-family files**, from the central directory in the last 4 KB: programs
  inside, archives inside, macros (vbaProject.bin), Java archives, a .docx without `word/`, and
  locked (password-protected) ZIPs.
- **Stage 5, known malware**: is the file's MD5 or SHA-256 on ClamAV's list of known-malware
  hashes? The add-in puts DPF key pairs for the file's SHA-256 and MD5 in shares 1 and 2. Each
  relay evaluates its keys at every listed hash for files of that size (the size is public), adds
  the results up, and puts that sum into the MPC job; the two sums add up to 0 if the file isn't
  on the list (1 or 2 if it is), and each one alone looks random. The job turns that into a remove bit with the other stages, so
  the relays don't learn which stage, or whether stage 5, removed an attachment.
- **Stage 9, links in the body** (method B in the strategy doc): is a link in the body on a list
  of malicious links, or does its host belong to a listed domain? See "Links (stage 9)" below. A
  malware link blocks the message (Junk); a phishing link warns.

Only one bit per attachment is opened: remove it or not. The block and warn bits stay shared
and go to the add-in in the header. The rules are in `checks/checks_policy.py` (policy 3);
`checks/checks_ref.py` applies them to plaintext and is the specification;
`checks/smilies_checks.mpc` is the MP-SPDZ program, which must agree with it bit for bit.

| Server | What it does |
|---|---|
| Entry relays (port 25) | Postfix accepts the chunk at once and hands it to **mpc-check**, an after-queue content filter (`content_filter=mpccheck:dummy`, a pipe transport). mpc-check removes any `X-MPC-Malware` the sender wrote and keeps the chunk in `/var/spool/mpc-check` until the other relay has the chunk with the same `X-MPC-ID` (up to 10 minutes). Relay A then sends "start" with the attachment numbers and sizes; relay B checks it holds the same, and both run their MP-SPDZ party on their shares (up to 5 minutes). A asks B to "confirm" they got the same removed list; then each adds `X-MPC-Malware`, removes the attachments to remove, and passes its chunk back to Postfix with `sendmail`. Mail that isn't a chunk for its domain goes straight back. |
| Recipient's mail server | `X-MPC-Malware` is handled like `Authentication-Results`: on port 2525 (relays only) it keeps only its own domain's relays' headers; on port 25, and from its own users (port 587), it removes them all. |
| Outlook add-in | Adds the two relays' shares (mod 2^61 - 1). Warn or unchecked: rejoined with a banner and the category "MPC: malware check warning". Removed attachments are left out and named in the banner, by number and file name ("Attachment 2 (invoice.pdf.exe) was removed …"): each relay keeps a share of just the removed file's name field, so the add-in can rebuild the name but not the file. Block (a malware link, stage 9): not rejoined, chunks to Junk Email. Setting: `UseMalwareChecks`. |

The header each relay adds (named after itself, like Authentication-Results):

```
X-MPC-Malware: relay.provider-a.test; v=1; id=<X-MPC-ID>; checks=2,3,4,5,9; policy=3; links=3; removed=2; result=<block share>,<warn share>
```

`result` is this relay's share of two bits, block and warn: the two relays' shares add up (mod
2^61 - 1) to the verdict, which only the add-in learns. `removed` lists the attachments both
relays took out. Each relay also takes out of its chunk anything that isn't a share file or the
placeholder text (a file a broken or hostile sender put there in the clear, which would bypass
the shares and the checks), and says so with `outside=<count>`; the add-in then warns. `result=unchecked` means the job didn't run: the other relay's chunk didn't arrive
in time, the job failed or took too long, the relays disagreed, or the message wasn't split in two.
`checks=2,3,4` (without 5) means the job ran without stage 5, because the two relays had no
hash list in common (see below). `links=` is the number of links stage 9 found in the body;
without it, stage 9 didn't run (no link lists on relay A yet, or `link_check = "off"`). A
message without attachments gets `checks=9` and only the link check.

**How long it takes.** Each attachment costs the same, whatever its size: about 0.7 seconds and
76 MB sent each way on a fast machine (about 145,000 small zero tests, mostly the ZIP name scan). On
`t3.micro` relays, whose sustained network speed is low, expect roughly 10–20 seconds per
attachment; the job limit is 300 seconds, so a message with many attachments may come out
`unchecked` (raise `job_limit_seconds` in `/etc/mpc-check.conf` on both relays, or use a larger
`instance_type`). The relays share one availability zone, so this traffic isn't billed.
Stage 5 adds little: a lookup takes about 0.2 s per 1,000 listed hashes of the file's size
(per attachment, before the job; MD5 entries take half as long), and the MPC part is about 120
multiplications per attachment.

**The known-malware list (stage 5).** The relays install `clamav-freshclam`, which downloads
ClamAV's signature databases into `/var/lib/clamav` and keeps them current (with its database
test turned off: loading the databases into ClamAV's engine needs more memory than a t3.micro
has, and only the hash lists are used). Every hour `mpc-hashlist.timer` runs `hashlist.py
build`, which reads the whole-file hash signatures (`.hdb` and `.hsb`: `hash:size:name`) out of
them, keeps the MD5 and SHA-256 ones (about 540,000 MD5 and a few hundred SHA-256; the handful
of SHA-1 entries are skipped) and writes an index sorted by size to
`/var/lib/mpc-check/hashes/hashes-<id>.idx`, where the id is a hash of the entries. The add-in
sends a key pair for each attachment's SHA-256 and one for its MD5; each relay evaluates the
SHA-256 key at the listed SHA-256s of the file's size and the MD5 key at the listed MD5s, and
inputs the total. A new file
is written only when the entries changed, and the last 6 are kept. Before a job, relay A sends
the ids it has and relay B picks the newest one it also has; both look up in that one. If they
have none in common (one relay updated and the other not yet, or `hashlist.py` hasn't run yet,
about 10 minutes after boot), the job runs without stage 5 (`checks=2,3,4`) and the log says so.
`sudo -u mpccheck python3 /usr/local/lib/mpc-check/hashlist.py stats` shows each list's size.
Variable `known_malware` (`clamav`, or `off`).

**Installation.** The relays' scripts are too big for EC2 user data, so OpenTofu puts them in an
S3 bucket (`mpc-lab-files-…`) that only this VPC can read, through an S3 gateway endpoint; each
relay checks them against SHA-256 sums from the repository. Each relay downloads the MP-SPDZ
0.4.4 release from GitHub (78 MB, checked against its SHA-256) into `/opt/mp-spdz`, and gets a
TLS key for MP-SPDZ (`/var/lib/mpc-check/<domain>/Player-Data`) from OpenTofu. MP-SPDZ's release
binaries need an x86-64 CPU with ADX (t3 has it); otherwise the relay falls back to the stub.
Variables: `malware_engine` (`mpc`, or `stub`) and `encrypted_zip` (`warn`, or `remove` to remove
every locked ZIP).

**Try stage 5.** Real malware isn't needed: put a harmless file's hash on the list. In PowerShell,
`(Get-FileHash .\test.txt -Algorithm MD5).Hash` (or `(Get-FileHash .\test.txt).Hash` for the
SHA-256) and `(Get-Item .\test.txt).Length`; add them to `terraform.tfvars` as
`test_malware_hashes = ["<hash> <length>"]` and run `tofu apply` (this rebuilds the relays: their
user data changes). Within the hour both relays' lists hold it
(`hashlist.py stats` shows `extra-hashes.txt` with 1 entry; to rebuild at once,
`sudo systemctl start mpc-hashlist` on each). Send bob `test.txt` with another file: the add-in
rejoins the message without `test.txt` and names it in the banner, and the header says
`checks=2,3,4,5`. Change one byte of the file and send it again: it goes through.

**Links (stage 9).** The body is shared as its plain-text version (UTF-8). Three MPC steps,
all run by the two entry relays (`checks/links.py`, `smilies_links_find.mpc`,
`smilies_links_tag.mpc`; `checks/links_params.py` holds the parameters):

1. Find the markers `https://`, `http://` and `www.` (any case) in the whole body, in pieces of
   128 KB that overlap by 7 bytes (so a marker across a boundary is found; the pieces keep the
   relays' memory use small), and open where they are: the relays learn where each link starts
   and its scheme, nothing else.
2. For each link, in a 256-byte window from its start (in batches of 64 links): find, without opening them,
   where the host ends (the first `/`, `:`, `?` or end character after the scheme) and where the
   link ends (space, quote, `<`, `>`, `#`, a line break). Candidate pieces: the host and each part
   of it after a dot or an `@` (so `cdn.evil.test` matches a listed `evil.test`), and the whole
   link without its scheme, also without its last one or two characters if they are a `/` or
   punctuation after a link in a sentence (`.`, `,`, `;`, `:`, `!`, `?`, `)`), so
   `https://x.test/login/.` matches a listed `x.test/login` but `https://x.test/login2` doesn't. Every position of the window is a slot, filled with a piece's fingerprint (linear,
   so computed locally) or a random value; relay A's keyed PRF (24 rounds of x ↦ (x + k)^17, a
   new key for each message) is applied in MPC and the tags are opened to relay B only.
3. Relay A has sent relay B, with "start", the tags of its lists' entries under the same key.
   Relay B looks its tags up and puts two bits into the main job: a malware link (block), a
   phishing link (warn). Case doesn't matter.

The lists: the OpenPhish community feed (phishing links; free, non-commercial use only), URLhaus
(malware links; with your abuse.ch Auth-Key in `urlhaus_auth_key`) and your own entries in
`test_malicious_links`. `mpc-linklist.timer` rebuilds them every 6 hours into
`/var/lib/mpc-check/links` with `linklist.py build`; `linklist.py stats` shows what's in them.
Only relay A uses them. Variable `link_check` (`on`, or `off`). The key ends up in the relays'
user data: anyone who can read the instances' attributes in your AWS account can read it.

What stage 9 doesn't see: links without a marker (a bare `evil.test/login`), links only in the
HTML version of the message (buttons, images), links inside attachments, and links behind a URL
shortener. Cost (measured here, two parties on one machine): a 58 KB body with 20 links, about
10 s; a 333 KB body with 5 links, 15 s; 100 links, 42 s. It grows with the body's length and the
number of links, not with the size of the lists. A job that takes longer than
`job_limit_seconds` (300) goes on unchecked.

**Benchmark stage 9.** `bench.py` (on every relay, in `/usr/local/lib/mpc-check/`) runs stage 9
between the two relays of a pair over the real network, on synthetic bodies of chosen sizes with
chosen numbers of links, and writes each step's time, the data each relay sent and the rounds
(from MP-SPDZ's log) to a CSV. Run it on relay-a and relay-b at about the same time, with the
same arguments, while no mail is being checked (it uses the same MP-SPDZ port as the jobs):

```
sudo -u mpccheck python3 /usr/local/lib/mpc-check/bench.py --domain blue.mpc --sizes 2,16,64,256 --links 1,10,50 --repeat 3 --out /tmp/bench.csv
```

Each relay prints one line per case and writes `/tmp/bench.csv`; relay B's lines end in
`hit 1` when the lookups found the listed link the bodies contain. Relay A's CSV also has the
time to tag a list of `--list-size` entries. Measured with both relays on one machine (no real
network): 2 KB with 1 link 0.8 s; 200 KB with 70 links 32 s and 3.4 GB sent per relay. Tagging
costs about 40 MB per link, so on AWS the network between the relays matters.

**Try stage 9.** In `terraform.tfvars`:
`test_malicious_links = ["malware domain bad-example.test", "phishing link https://phish-example.test/login"]`,
then `tofu apply` (this rebuilds the servers). Check the lists on relay-a:
`sudo -u mpccheck python3 /usr/local/lib/mpc-check/linklist.py stats`. Send bob a message with
`https://www.bad-example.test/file` in the text: it goes to Junk (block). One with
`https://phish-example.test/login` gets the warning banner. `journalctl -u mpc-check` on relay-a
shows `links: N found, checked in …s`.

**Try it.** Send bob a message from alice with a few attachments, for example a PDF, a program
renamed `invoice.pdf`, a ZIP with a `.exe` inside and an old `.doc`. Bob's add-in should rejoin it
without the second and third, name them in the banner, and warn because of the `.doc`. The test
files `checks/make_corpus.py DIR` writes are in the add-in's layout (name field + file), not
ordinary files; `checks/checks_ref.py --raw NAME FILE` shows what an ordinary file would get.

**The stub, to test the add-in's actions.** Set `engine = stub` in `/etc/mpc-check.conf` on
**both** of the recipient's entry relays, then `stub_verdict` (pass, warn, block, unchecked,
remove:N), and restart mpc-check (`sudo systemctl restart mpc-check`).

**Partner down**: stop mpc-check on relay-b (`sudo systemctl stop mpc-check`) and send bob a
message. Postfix still hands chunk 2 to relay-b's spool, but nobody answers relay-a on port 2600,
so after 10 minutes relay-a passes chunk 1 on with `result=unchecked`. Start mpc-check on relay-b
again: chunk 2, now older than 10 minutes, goes on unchecked too.

**On a relay**: `sudo -u mpccheck mpc-check status` lists the chunks waiting;
`journalctl -u mpc-check` shows each job (`hash list <id> (<N> entries) looked up in 0.1s`,
`MPC party 0 done in 4.1s, removed [2]`) and verdict
(`passed on after 6.3s: …`); a failed job leaves MP-SPDZ's output in
`/var/lib/mpc-check/jobs/<X-MPC-ID>/party.log`.

**Tests without AWS** (from `lab/aws-opentofu`): `python3 -m unittest discover -s tests -v` runs
the reference checker on the test files, and two mpc-check daemons on 127.0.0.1 with a stand-in
for sendmail and for MP-SPDZ. With MP-SPDZ unpacked somewhere (and `Scripts/setup-ssl.sh 2`
run there, `semi-party.x` copied to its top directory, and the two files from `checks/` linked
into `Programs/Source`), `MPSPDZ_DIR=<it> python3 -m unittest discover -s tests` also runs the
real job, and `checks/run_local.py <it> --debug --random 40` compares every intermediate bit of
the MPC program with the reference on the test files and 40 random ones (add `--hashes` to put
every third file on a hash list, as stage 5 would). Stage 5's tests need Python's
`cryptography` package (`pip install cryptography`); they check the Python DPF against vectors
made by the add-in's C# code (`tests/data/dpf_vectors.json`).

## Troubleshooting

| Symptom | Check |
|---|---|
| `explicit deny in a service control policy` | `region` must be the one your account allows EC2 in |
| Message goes out unsplit | `DnsServers=` line in `settings.ini` and Outlook restarted; the SRV check above; `%LOCALAPPDATA%\MpcOutlookAddIn\mpc.log` |
| Outlook can't connect | Your public IP address still matches `admin_cidr`; setup finished (`/var/lib/mpc-lab/ready`) |
| Mail stuck on a server | `postqueue -p` and `/var/log/mail.log` on that server |
| Mail held on a relay or a mail server with `451 4.7.1 Service unavailable - try again later` | A sender-check service is down: `systemctl status opendkim opendmarc` on that server (and `mpc-fromcheck` on a mail server) |
| Outlook can't send: `553 5.7.1 The From: header must be your own address` | The account's From: address isn't its login@domain. Check the account's email address in Outlook |
| The add-in says a message "failed the sender checks" | The reason is in its report and in `mpc.log`. A lab built before the sender checks doesn't add `Authentication-Results`: run `tofu apply`, or set `RequireSenderChecks=false` in the add-in's settings |
| Chunks don't arrive, and `mpc-check status` on a relay lists them | The other relay's mpc-check isn't running or can't be reached on port 2600: `systemctl status mpc-check` and `journalctl -u mpc-check` on both. Chunks go on with `result=unchecked` after 10 minutes |
| Every message comes out `result=unchecked` with `checks=none` quickly | The MPC job failed: `journalctl -u mpc-check` on relay-a says why; `/var/lib/mpc-check/jobs/*/party.log` has MP-SPDZ's output. `engine` in `/etc/mpc-check.conf` (bootstrap falls back to `stub` without MP-SPDZ); both relays need the same `encrypted_zip` |
| A relay's setup stops at "could not fetch …/relay/…" | The S3 bucket or its gateway endpoint: `tofu apply` again; `curl -I` the URL from the relay |
| Postfix on a relay logs `relay=mpccheck … status=deferred` | mpc-check couldn't take the chunk (its spool or config): `journalctl -u mpc-check`, `/etc/mpc-check.conf`. Postfix keeps the chunk and retries |
| Every rejoined message has a "not checked for malware" banner | The relays don't add `X-MPC-Malware` (a lab built before the malware checks): run `tofu apply`, or set `UseMalwareChecks=false` in the add-in's settings |
| `dkim=temperror` or `dkim=permerror (no key)` | The DKIM record: `tofu output -raw check_sender_records`, and `systemctl status systemd-resolved` on the relay |

## Cost and clean-up

Six `t3.micro` servers with "standard" CPU credits, plus their public IPv4 addresses, cost
roughly US$2.50–3 a day in Sydney while the lab exists, which the free-plan credits cover. The S3
bucket with the relays' scripts costs next to nothing. Run `tofu destroy` to remove everything
(the bucket too).

## Notes

- The mail passwords, the DKIM private keys and the relays' MP-SPDZ TLS keys are in the OpenTofu
  state file and in the servers' user data (gzip-compressed, since a script with a DKIM key is
  over the 16 KB EC2 allows). Treat both as secrets; this lab is for testing only. To read the user data:
  `aws ec2 describe-instance-attribute --instance-id <id> --attribute userData --query UserData.Value --output text`,
  then base64-decode and gunzip it.
- These `.tf` files also work with Terraform 1.6 or later.
