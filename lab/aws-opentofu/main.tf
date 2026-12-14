# MPCoMPC test lab: one VPC, six Ubuntu 24.04 servers.
#
#   mta-sender    mail.green.mpc           green.mpc mail server (alice) + DNS for green.mpc
#   mx-recipient  mail.blue.mpc            blue.mpc mail server (bob) + DNS for blue.mpc
#   relay-a .. d  relay.provider-a.test .. relay.provider-d.test; a <-> c and b <-> d are linked
#
# Each mail domain publishes its own two entry relays as _mpc1/_mpc2._tcp SRV records:
#
#   blue.mpc   _mpc1 -> relay-a (priority 10)   _mpc2 -> relay-b (priority 11)
#   green.mpc  _mpc1 -> relay-c (priority 10)   _mpc2 -> relay-d (priority 11)
#
# An entry relay hands mail for its domain to its linked partner, which delivers it:
#
#   alice -> bob    chunk 1: relay-a -> relay-c -> mail.blue.mpc   chunk 2: relay-b -> relay-d
#   bob -> alice    chunk 1: relay-c -> relay-a -> mail.green.mpc  chunk 2: relay-d -> relay-b
#
# Both mail servers apply the X-MPC-Via rule to mail their users submit (port 587).
#
# Sender checks (stage 1 of malware detection): each mail domain publishes SPF, DKIM and DMARC
# records; its mail server DKIM-signs what its users submit; each chunk is checked (blocklist,
# SPF, DKIM, DMARC) where it enters the recipient's MPC relays, which record the results in
# Authentication-Results; the recipient's mail server keeps only its own relays' results; the
# Outlook add-in rejoins a message only when every chunk passed.
#
# Malware checks (stages 2-4): a mail domain's two entry relays (relay-a and relay-b for blue.mpc)
# hold the two shares of each chunk, so they run the checks together as an after-queue content
# filter (mpc-check on port 2600, MP-SPDZ on 2601) and add X-MPC-Malware to each chunk: file
# type, extension and ZIP/Office contents (stages 2-4), on the shares, in MPC.
# Mail between the servers stays on private addresses inside the VPC.
# All lab names (green.mpc, blue.mpc, provider-a.test .. provider-d.test) exist only in the lab DNS; the servers
# never ask the internet about them.

locals {
  hosts = {
    "mta-sender" = {
      subnet     = 1
      role       = "mailhost"
      fqdn       = "mail.green.mpc"
      domain     = "green.mpc"
      mail_user  = "alice"
      lab_dns    = true
      elastic_ip = true
    }
    "relay-a" = {
      subnet     = 2
      role       = "relay"
      fqdn       = "relay.provider-a.test"
      domain     = "provider-a.test"
      mail_user  = ""
      lab_dns    = false
      elastic_ip = false
    }
    "relay-b" = {
      subnet     = 3
      role       = "relay"
      fqdn       = "relay.provider-b.test"
      domain     = "provider-b.test"
      mail_user  = ""
      lab_dns    = false
      elastic_ip = false
    }
    "mx-recipient" = {
      subnet     = 4
      role       = "mailhost"
      fqdn       = "mail.blue.mpc"
      domain     = "blue.mpc"
      mail_user  = "bob"
      lab_dns    = true
      elastic_ip = true
    }
    "relay-c" = {
      subnet     = 5
      role       = "relay"
      fqdn       = "relay.provider-c.test"
      domain     = "provider-c.test"
      mail_user  = ""
      lab_dns    = false
      elastic_ip = false
    }
    "relay-d" = {
      subnet     = 6
      role       = "relay"
      fqdn       = "relay.provider-d.test"
      domain     = "provider-d.test"
      mail_user  = ""
      lab_dns    = false
      elastic_ip = false
    }
  }

  # The relays each mail domain publishes as _mpc1._tcp, _mpc2._tcp, ... SRV records (in that
  # order, with priorities 10, 11, ...). Chunk n of a message to that domain enters at relay n.
  mpc_srv = {
    "blue.mpc"  = ["relay-a", "relay-b"]
    "green.mpc" = ["relay-c", "relay-d"]
  }

  # Linked relays. An entry relay hands mail for its domain to its partner, which delivers it
  # to the domain's mail server; so each chunk passes through both relays of one link.
  relay_links = [["relay-a", "relay-c"], ["relay-b", "relay-d"]]
  relay_partner = merge(
    { for l in local.relay_links : l[0] => l[1] },
    { for l in local.relay_links : l[1] => l[0] },
  )

  # Postfix transport table for each relay: "<domain> smtp:[partner]:2525" for the domains it is
  # an entry relay of, and "<domain> smtp:[mail server]:2525" for the other lab domains. Port 2525
  # (relays only) is how the relays reach each other and the mail servers, keeping the entry
  # relay's Authentication-Results; port 25 removes them. Other domains: MX lookup as usual.
  relay_transport = {
    for k, h in local.hosts : k => join("\n", [
      for d in sort(keys(local.mail_domains)) : (
        contains(lookup(local.mpc_srv, d, []), k) && contains(keys(local.relay_partner), k)
        ? "${d} smtp:[${local.hosts[local.relay_partner[k]].fqdn}]:2525"
        : "${d} smtp:[${local.mail_domains[d]}]:2525"
      )
    ]) if h.role == "relay"
  }

  subnet_cidr  = { for k, h in local.hosts : k => cidrsubnet(var.vpc_cidr, 8, h.subnet) }
  private_ip   = { for k, h in local.hosts : k => cidrhost(local.subnet_cidr[k], 10) }
  vpc_resolver = cidrhost(var.vpc_cidr, 2) # AmazonProvidedDNS

  # Mail domain => its mail server's name (also its MX).
  mail_domains = { for k, h in local.hosts : h.domain => h.fqdn if h.role == "mailhost" }

  # Every domain used in the lab (mail domains and relay provider domains).
  lab_domains     = sort(distinct([for h in values(local.hosts) : h.domain]))
  relay_domains   = sort(distinct([for h in values(local.hosts) : h.domain if h.role == "relay"]))
  lab_dns_domains = join(" ", [for d in local.lab_domains : "~${d}"]) # systemd-resolved routing domains

  # The DNS servers: every mail server runs dnsmasq for its own domain.
  lab_dns_hosts   = sort([for k, h in local.hosts : k if h.lab_dns])
  lab_dns_servers = join(" ", [for k in local.lab_dns_hosts : local.private_ip[k]])

  # dnsmasq configuration for each DNS server. It answers for its own mail domain (A, MX and
  # that domain's MPC SRV records) and for the relay names, and forwards the other mail domains
  # to their own DNS servers, as a resolver follows a delegation. "local=" makes dnsmasq answer
  # a domain itself and never forward it.
  lab_dns_records = {
    for k in local.lab_dns_hosts : k => join("\n", concat(
      ["# ${local.hosts[k].domain}: answered here"],
      ["local=/${local.hosts[k].domain}/"],
      [for h in sort(keys(local.hosts)) : "host-record=${local.hosts[h].fqdn},${local.private_ip[h]}" if local.hosts[h].domain == local.hosts[k].domain],
      ["mx-host=${local.hosts[k].domain},${local.hosts[k].fqdn},10"],
      [
        for i, r in lookup(local.mpc_srv, local.hosts[k].domain, []) :
        "srv-host=_mpc${i + 1}._tcp.${local.hosts[k].domain},${local.hosts[r].fqdn},25,${10 + i},0"
      ],
      ["", "# Sender checks: SPF, DKIM key and DMARC policy for ${local.hosts[k].domain}"],
      ["txt-record=${local.hosts[k].domain},\"v=spf1 ip4:${local.private_ip[k]} -all\""],
      # A TXT string holds at most 255 characters, so the DKIM key is split into several.
      ["txt-record=${local.dkim_selector}._domainkey.${local.hosts[k].domain},${join(",", [for part in regexall(".{1,250}", local.dkim_txt[local.hosts[k].domain]) : "\"${part}\""])}"],
      ["txt-record=_dmarc.${local.hosts[k].domain},\"${local.dmarc_record}\""],
      ["", "# Relay names (every DNS server carries these)"],
      [for d in local.relay_domains : "local=/${d}/"],
      [for h in sort(keys(local.hosts)) : "host-record=${local.hosts[h].fqdn},${local.private_ip[h]}" if local.hosts[h].role == "relay"],
      ["", "# Other mail domains: asked of their own DNS servers"],
      [
        for o in local.lab_dns_hosts : "server=/${local.hosts[o].domain}/${local.private_ip[o]}"
        if local.hosts[o].domain != local.hosts[k].domain
      ],
    ))
  }

  # Sender checks (stage 1). Each mail domain signs with its own DKIM key under this selector.
  dkim_selector = "mpc"
  dkim_txt = {
    for d in keys(local.mail_domains) : d => "v=DKIM1; k=rsa; p=${replace(replace(replace(trimspace(tls_private_key.dkim[d].public_key_pem), "-----BEGIN PUBLIC KEY-----", ""), "-----END PUBLIC KEY-----", ""), "\n", "")}"
  }
  # Reject mail whose From: domain passed neither SPF nor DKIM for that domain; DKIM must be
  # signed by exactly that domain, SPF may be a subdomain.
  dmarc_record = "v=DMARC1; p=reject; adkim=s; aspf=r"

  # The relays' private addresses: a chunk arriving from one of them is on its second hop, so
  # the next relay doesn't check SPF (the address isn't the sender's).
  relay_addresses = join(",", [for k in sort(keys(local.hosts)) : "${local.private_ip[k]}/32" if local.hosts[k].role == "relay"])

  # For each mail domain, its MPC relays' names as a regular expression: the only
  # Authentication-Results its mail server keeps on incoming mail.
  provider_ids_regex = {
    for d in keys(local.mpc_srv) : d => join("|", [for r in local.mpc_srv[d] : replace(local.hosts[r].fqdn, ".", "\\.")])
  }

  # Malware checks (stages 2-4). A mail domain's two entry relays (its _mpc1 and _mpc2 relays)
  # hold the two shares of each chunk sent to it, so they are the pair that runs the MPC job,
  # talking to each other on port 2600 (mpc-check) and 2601 (MP-SPDZ). The _mpc1 relay has role
  # A, drives the job and is MP-SPDZ party 0. One line per domain a relay checks:
  # "<domain> <peer name> <peer address> <role>".
  check_peer = {
    for k, h in local.hosts : k => {
      for d, relays in local.mpc_srv : d => relays[1 - index(relays, k)]
      if contains(relays, k) && length(relays) == 2
    } if h.role == "relay"
  }
  check_pairs = {
    for k, peers in local.check_peer : k => join("\n", [
      for d in sort(keys(peers)) :
      "${d} ${local.hosts[peers[d]].fqdn} ${local.private_ip[peers[d]]} ${local.mpc_srv[d][0] == k ? "A" : "B"}"
    ])
  }

  # MP-SPDZ party of each checking relay (0 for role A, 1 for B) and the two TLS certificates of
  # its pair. A relay checks one domain in this lab.
  mpc_party = {
    for k, peers in local.check_peer : k => (local.mpc_srv[keys(peers)[0]][0] == k ? 0 : 1)
    if length(peers) > 0
  }
  mpc_pair = {
    for k, peers in local.check_peer : k => local.mpc_srv[keys(peers)[0]] if length(peers) > 0
  }

  # The relays' scripts are too big for EC2 user data (16 KB); they are put in an S3 bucket that
  # only this VPC can read, and each relay checks them against these SHA-256 sums.
  relay_files = {
    "mpc-check.py"           = "templates/mpc-check.py"
    "checks_policy.py"       = "checks/checks_policy.py"
    "checks_mpc.py"          = "checks/checks_mpc.py"
    "dpf.py"                 = "checks/dpf.py"
    "hashlist.py"            = "checks/hashlist.py"
    "links_params.py"        = "checks/links_params.py"
    "links.py"               = "checks/links.py"
    "linklist.py"            = "checks/linklist.py"
    "bench.py"               = "checks/bench.py"
    "smilies_links_find.mpc" = "checks/smilies_links_find.mpc"
    "smilies_links_tag.mpc"  = "checks/smilies_links_tag.mpc"
    "smilies_checks.mpc"     = "checks/smilies_checks.mpc"
  }
  # Without Windows line endings, whatever Git did on checkout: the files run on Linux.
  relay_file_content = { for n, p in local.relay_files : n => replace(file("${path.module}/${p}"), "\r\n", "\n") }
  relay_file_sums    = join("\n", [for n in sort(keys(local.relay_file_content)) : "${n} ${sha256(local.relay_file_content[n])}"])

  # MP-SPDZ release the relays install (x86-64 binaries; their CPU needs ADX, which t3 has).
  mpspdz_version = "0.4.4"
  mpspdz_url     = "https://github.com/data61/MP-SPDZ/releases/download/v0.4.4/mp-spdz-0.4.4.tar.xz"
  mpspdz_sha256  = "73d6473526101b4433999fc4f7521fdfdc53ddf018e5f64480518d6293f62760"

  az   = sort(data.aws_ec2_instance_type_offerings.this.locations)[0]
  arch = contains(data.aws_ec2_instance_type.this.supported_architectures, "arm64") ? "arm64" : "amd64"

  mail_passwords = {
    alice = random_password.mail["alice"].result
    bob   = random_password.mail["bob"].result
  }
}

# ---------------------------------------------------------------------------------------------
# Lookups
# ---------------------------------------------------------------------------------------------

data "aws_ec2_instance_type" "this" {
  instance_type = var.instance_type
}

# An availability zone that offers the chosen instance type.
data "aws_ec2_instance_type_offerings" "this" {
  location_type = "availability-zone"

  filter {
    name   = "instance-type"
    values = [var.instance_type]
  }
}

data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-${local.arch}-server-*"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

# One DKIM key pair per mail domain. The private key goes only to that domain's mail server; the
# public key is published in its DNS (mpc._domainkey.<domain>).
resource "tls_private_key" "dkim" {
  for_each  = local.mail_domains
  algorithm = "RSA"
  rsa_bits  = 2048
}

# MP-SPDZ connects the two relays of a pair over TLS: one key and certificate per relay, with the
# party name ("P0" or "P1") MP-SPDZ expects. Each relay gets its own key and both certificates.
resource "tls_private_key" "mpc" {
  for_each    = local.mpc_party
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_self_signed_cert" "mpc" {
  for_each              = local.mpc_party
  private_key_pem       = tls_private_key.mpc[each.key].private_key_pem
  validity_period_hours = 24 * 365 * 5
  allowed_uses          = ["digital_signature", "key_encipherment", "server_auth", "client_auth"]

  subject {
    common_name = "P${each.value}"
  }
}

resource "random_password" "mail" {
  for_each = toset(["alice", "bob"])
  length   = 20
  special  = false
}

# ---------------------------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------------------------

resource "aws_vpc" "lab" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = { Name = "${var.name_prefix}-vpc" }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "${var.name_prefix}-igw" }
}

# One subnet per server, so each "provider" sits in its own network segment. All subnets are
# public so the servers can install packages without a (paid) NAT gateway; the security groups
# below decide what can reach them.
resource "aws_subnet" "lab" {
  for_each = local.hosts

  vpc_id                  = aws_vpc.lab.id
  cidr_block              = local.subnet_cidr[each.key]
  availability_zone       = local.az
  map_public_ip_on_launch = true

  tags = { Name = "${var.name_prefix}-${each.key}" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }

  tags = { Name = "${var.name_prefix}-public" }
}

resource "aws_route_table_association" "lab" {
  for_each       = aws_subnet.lab
  subnet_id      = each.value.id
  route_table_id = aws_route_table.public.id
}

# ---------------------------------------------------------------------------------------------
# Files for the relays: an S3 bucket only this VPC can read (through a gateway endpoint)
# ---------------------------------------------------------------------------------------------

resource "random_id" "files" {
  byte_length = 4
}

resource "aws_s3_bucket" "files" {
  bucket        = "${var.name_prefix}-files-${random_id.files.hex}"
  force_destroy = true # tofu destroy removes it with its files
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.lab.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.public.id]

  tags = { Name = "${var.name_prefix}-s3" }
}

# Anyone may read relay/* but only through this VPC's endpoint, which AWS does not count as
# public access, so it works with S3 Block Public Access on.
data "aws_iam_policy_document" "files" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.files.arn}/relay/*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceVpce"
      values   = [aws_vpc_endpoint.s3.id]
    }
  }
}

resource "aws_s3_bucket_policy" "files" {
  bucket = aws_s3_bucket.files.id
  policy = data.aws_iam_policy_document.files.json
}

resource "aws_s3_object" "relay" {
  for_each     = local.relay_file_content
  bucket       = aws_s3_bucket.files.id
  key          = "relay/${each.key}"
  content      = each.value
  content_type = "text/plain; charset=utf-8"
}

# ---------------------------------------------------------------------------------------------
# Security groups
# ---------------------------------------------------------------------------------------------

# Servers talk to each other freely (SMTP 25, DNS 53) on private addresses.
resource "aws_security_group" "internal" {
  name        = "${var.name_prefix}-internal"
  description = "Traffic between lab servers, and all outbound traffic"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "Anything from inside the lab VPC"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [var.vpc_cidr]
  }

  egress {
    description = "All outbound"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { Name = "${var.name_prefix}-internal" }
}

# What Outlook on your laptop needs: IMAP and authenticated SMTP submission.
resource "aws_security_group" "mail_client" {
  name        = "${var.name_prefix}-mail-client"
  description = "IMAPS and SMTP submission from the admin laptop"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "IMAP over TLS"
    from_port   = 993
    to_port     = 993
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  ingress {
    description = "SMTP submission (STARTTLS)"
    from_port   = 587
    to_port     = 587
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  tags = { Name = "${var.name_prefix}-mail-client" }
}

# The Outlook add-in on your laptop looks up the _mpcN._tcp SRV records on the lab DNS server.
resource "aws_security_group" "lab_dns" {
  name        = "${var.name_prefix}-lab-dns"
  # Kept as first created: AWS can't change a security group's description in place.
  description = "Lab DNS (SRV/MX/A records for the .test domains) from the admin laptop"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "DNS over UDP"
    from_port   = 53
    to_port     = 53
    protocol    = "udp"
    cidr_blocks = [var.admin_cidr]
  }

  ingress {
    description = "DNS over TCP"
    from_port   = 53
    to_port     = 53
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  tags = { Name = "${var.name_prefix}-lab-dns" }
}

resource "aws_security_group" "ssh" {
  count = var.ssh_public_key == "" ? 0 : 1

  name        = "${var.name_prefix}-ssh"
  description = "SSH from the admin laptop"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "SSH"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  tags = { Name = "${var.name_prefix}-ssh" }
}

# ---------------------------------------------------------------------------------------------
# Shell access through AWS Systems Manager Session Manager (no SSH key or open port needed)
# ---------------------------------------------------------------------------------------------

resource "aws_iam_role" "instance" {
  name = "${var.name_prefix}-instance"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.instance.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "instance" {
  name = "${var.name_prefix}-instance"
  role = aws_iam_role.instance.name
}

resource "aws_key_pair" "admin" {
  count      = var.ssh_public_key == "" ? 0 : 1
  key_name   = "${var.name_prefix}-admin"
  public_key = var.ssh_public_key
}

# ---------------------------------------------------------------------------------------------
# Servers
# ---------------------------------------------------------------------------------------------

resource "aws_instance" "lab" {
  for_each = local.hosts

  ami                  = data.aws_ami.ubuntu.id
  instance_type        = var.instance_type
  subnet_id            = aws_subnet.lab[each.key].id
  private_ip           = local.private_ip[each.key]
  iam_instance_profile = aws_iam_instance_profile.instance.name
  key_name             = var.ssh_public_key == "" ? null : aws_key_pair.admin[0].key_name

  vpc_security_group_ids = concat(
    [aws_security_group.internal.id],
    each.value.role == "relay" ? [] : [aws_security_group.mail_client.id],
    each.value.lab_dns ? [aws_security_group.lab_dns.id] : [],
    var.ssh_public_key == "" ? [] : [aws_security_group.ssh[0].id],
  )

  # Installs and configures this server's role on first boot (log: /var/log/cloud-init-output.log).
  # Compressed: EC2 allows 16 KB of user data, and the script plus a DKIM key is more than that.
  # cloud-init unpacks it. (To read it: aws ec2 describe-instance-attribute ... --attribute
  # userData, then base64-decode and gunzip.)
  user_data_base64 = base64gzip(templatefile("${path.module}/templates/bootstrap.sh.tftpl", {
    role            = each.value.role
    fqdn            = each.value.fqdn
    domain          = each.value.domain
    mail_user       = each.value.mail_user
    mail_password   = each.value.mail_user == "" ? "" : local.mail_passwords[each.value.mail_user]
    run_lab_dns     = each.value.lab_dns ? "yes" : "no"
    relay_transport = lookup(local.relay_transport, each.key, "")
    vpc_cidr        = var.vpc_cidr
    vpc_resolver    = local.vpc_resolver
    lab_dns_servers = local.lab_dns_servers
    lab_dns_listen  = local.private_ip[each.key]
    lab_dns_records = lookup(local.lab_dns_records, each.key, "")
    lab_dns_domains = local.lab_dns_domains

    # Sender checks (stage 1)
    dkim_selector      = local.dkim_selector
    dkim_private_key   = each.value.role == "mailhost" ? trimspace(tls_private_key.dkim[each.value.domain].private_key_pem_pkcs8) : ""
    domain_regex       = replace(each.value.domain, ".", "\\.")
    provider_ids_regex = lookup(local.provider_ids_regex, each.value.domain, "")
    relay_addresses    = local.relay_addresses
    blocked_cidrs      = var.blocked_cidrs

    # Malware checks (stages 2-4)
    check_pairs     = lookup(local.check_pairs, each.key, "")
    relay_files_url = "https://${aws_s3_bucket.files.bucket}.s3.${var.region}.amazonaws.com/relay"
    relay_files     = each.value.role == "relay" ? local.relay_file_sums : ""
    mpc_engine      = var.malware_engine
    encrypted_zip   = var.encrypted_zip
    known_malware   = var.known_malware
    test_hashes     = join("\n", [for h in var.test_malware_hashes : lower(trimspace(h))])
    link_check      = var.link_check
    test_links      = join("\n", [for l in var.test_malicious_links : trimspace(l)])
    urlhaus_key     = each.value.role == "relay" ? var.urlhaus_auth_key : ""
    mpc_address     = local.private_ip[each.key]
    mpc_party       = contains(keys(local.mpc_party), each.key) ? tostring(local.mpc_party[each.key]) : ""
    mpc_key         = contains(keys(local.mpc_party), each.key) ? trimspace(tls_private_key.mpc[each.key].private_key_pem) : ""
    mpc_cert_p0     = contains(keys(local.mpc_party), each.key) ? trimspace(tls_self_signed_cert.mpc[local.mpc_pair[each.key][0]].cert_pem) : ""
    mpc_cert_p1     = contains(keys(local.mpc_party), each.key) ? trimspace(tls_self_signed_cert.mpc[local.mpc_pair[each.key][1]].cert_pem) : ""
    mpspdz_version  = local.mpspdz_version
    mpspdz_url      = local.mpspdz_url
    mpspdz_sha256   = local.mpspdz_sha256
  }))
  user_data_replace_on_change = true

  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = true
  }

  metadata_options {
    http_tokens = "required" # IMDSv2 only
  }

  # t3 instances otherwise default to "unlimited" CPU credits, which can be billed.
  credit_specification {
    cpu_credits = "standard"
  }

  tags = { Name = "${var.name_prefix}-${each.key}" }

  depends_on = [aws_route_table_association.lab, aws_iam_role_policy_attachment.ssm, aws_s3_bucket_policy.files,
  aws_s3_object.relay, aws_vpc_endpoint.s3]
}

# Fixed public addresses for the two servers Outlook connects to, so they survive a stop/start.
resource "aws_eip" "lab" {
  for_each = { for k, h in local.hosts : k => h if h.elastic_ip }

  domain   = "vpc"
  instance = aws_instance.lab[each.key].id

  tags = { Name = "${var.name_prefix}-${each.key}" }

  depends_on = [aws_internet_gateway.lab]
}
