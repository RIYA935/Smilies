variable "region" {
  description = "AWS region for the lab."
  type        = string
  default     = "ap-south-1" # Mumbai
}

variable "admin_cidr" {
  description = <<-EOT
    Your laptop's public IP address as a /32, e.g. "203.0.113.25/32". Only this address can
    reach the lab's IMAP (993), SMTP submission (587), DNS (53) and SSH (22) ports.
    Find it with: curl https://checkip.amazonaws.com
  EOT
  type        = string

  validation {
    condition     = can(cidrhost(var.admin_cidr, 0)) && var.admin_cidr != "0.0.0.0/0"
    error_message = "admin_cidr must be a CIDR block such as \"203.0.113.25/32\", and not 0.0.0.0/0."
  }
}

variable "instance_type" {
  description = "EC2 instance type for all four servers. t3.micro and t4g.micro are free-plan eligible."
  type        = string
  default     = "t3.micro"
}

variable "vpc_cidr" {
  description = "Address range of the lab VPC. Each server gets its own /24 inside it."
  type        = string
  default     = "10.20.0.0/16"
}

variable "ssh_public_key" {
  description = <<-EOT
    Optional SSH public key (contents of ~/.ssh/id_ed25519.pub). Leave empty to use AWS Systems
    Manager Session Manager only, which needs no open SSH port.
  EOT
  type        = string
  default     = ""
}

variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
  default     = "mpc-lab"
}

variable "blocked_cidrs" {
  description = <<-EOT
    Sender checks: addresses the relays refuse outright (connection-level reputation), e.g.
    ["10.20.4.10/32"] to refuse chunks from mail.blue.mpc while testing. Empty by default.
  EOT
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for c in var.blocked_cidrs : can(cidrhost(c, 0))])
    error_message = "Each entry in blocked_cidrs must be a CIDR block such as \"10.20.4.10/32\"."
  }
}

variable "malware_engine" {
  description = <<-EOT
    Malware checks at the relays: "mpc" runs stages 2-4 (file type, extension, inside ZIP and
    Office files) in MP-SPDZ on the shares; "stub" returns a fixed verdict (stub_verdict in
    /etc/mpc-check.conf) to test the add-in.
  EOT
  type        = string
  default     = "mpc"

  validation {
    condition     = contains(["mpc", "stub"], var.malware_engine)
    error_message = "malware_engine must be \"mpc\" or \"stub\"."
  }
}

variable "encrypted_zip" {
  description = <<-EOT
    Malware checks: what happens to a password-protected ZIP. "warn" (default): a warning, unless
    it holds something named like an archive, which is removed (as Gmail does). "remove": every
    locked ZIP is removed.
  EOT
  type        = string
  default     = "warn"

  validation {
    condition     = contains(["warn", "remove"], var.encrypted_zip)
    error_message = "encrypted_zip must be \"warn\" or \"remove\"."
  }
}

variable "known_malware" {
  description = <<-EOT
    Malware checks, stage 5: "clamav" (default): the relays download ClamAV's signature databases
    with freshclam and look each attachment's SHA-256 up in its file hash list, privately (DPF
    keys from the add-in, combined with stages 2-4 in the MPC job). "off": no stage 5.
  EOT
  type        = string
  default     = "clamav"

  validation {
    condition     = contains(["clamav", "off"], var.known_malware)
    error_message = "known_malware must be \"clamav\" or \"off\"."
  }
}

variable "test_malware_hashes" {
  description = <<-EOT
    Extra entries for the stage 5 list, to test it with harmless files: "<hash> <size in bytes>"
    (or "<hash> *" for any size), where the hash is the file's SHA-256 or its MD5 (ClamAV's list
    is mostly MD5). Both relays of a pair get the same ones. PowerShell:
    (Get-FileHash file).Hash, (Get-FileHash file -Algorithm MD5).Hash and (Get-Item file).Length.
  EOT
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for h in var.test_malware_hashes : can(regex("^([0-9A-Fa-f]{64}|[0-9A-Fa-f]{32}) +([0-9]+|\\*)$", trimspace(h)))])
    error_message = "Each test_malware_hashes entry must be \"<hash> <size>\" or \"<hash> *\", the hash being a SHA-256 (64 hex digits) or an MD5 (32)."
  }
}

variable "link_check" {
  description = <<-EOT
    Malware checks, stage 9 (links in the body, method B): "on" (default): the relays find the
    links in the shared body and look them up in the OpenPhish feed, URLhaus (with
    urlhaus_auth_key) and test_malicious_links, in MPC; a malware link blocks the message, a
    phishing link warns. "off": no stage 9.
  EOT
  type        = string
  default     = "on"

  validation {
    condition     = contains(["on", "off"], var.link_check)
    error_message = "link_check must be \"on\" or \"off\"."
  }
}

variable "urlhaus_auth_key" {
  description = "Your abuse.ch Auth-Key, for URLhaus's malware link list (stage 9). Empty: URLhaus is left out. It ends up in the relays' user data, readable by anyone who can read the instances' attributes in this AWS account."
  type        = string
  default     = ""
  sensitive   = true

  validation {
    condition     = can(regex("^[A-Za-z0-9_-]*$", var.urlhaus_auth_key))
    error_message = "urlhaus_auth_key must be letters, digits, - and _ only."
  }
}

variable "test_malicious_links" {
  description = <<-EOT
    Extra entries for the stage 9 lists, to test with harmless links: "<malware|phishing> <link|domain> <value>",
    e.g. "malware domain bad-example.test" (also matches its subdomains) or
    "phishing link https://example.test/login". Malware blocks the message (Junk); phishing warns.
  EOT
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for l in var.test_malicious_links : can(regex("^(malware|phishing) (link|domain) [^ ']+$", trimspace(l)))])
    error_message = "Each test_malicious_links entry must be \"<malware|phishing> <link|domain> <value>\" (no spaces or quotes in the value)."
  }
}
