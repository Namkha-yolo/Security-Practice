/* ============================================================
   Security+ SY0-701 Gamified Study App
   Single-file React 18 application
   ============================================================ */

const { useState, useEffect, useRef, useCallback } = React;

/* ----------------------------------------------------------
   CONSTANTS
   ---------------------------------------------------------- */
const XP_READ = 10;
const XP_RIGHT = 25;
const XP_WRONG = -10;
const XP_CHAPTER_BONUS = 100;
const TIMER_SECONDS = 15;

const LEVELS = [
  { name: "Script Kiddie", xp: 0 },
  { name: "Help Desk", xp: 100 },
  { name: "SOC Intern", xp: 250 },
  { name: "Analyst I", xp: 500 },
  { name: "Analyst II", xp: 800 },
  { name: "Threat Hunter", xp: 1200 },
  { name: "IR Lead", xp: 1800 },
  { name: "Pen Tester", xp: 2500 },
  { name: "Red Teamer", xp: 3500 },
  { name: "Architect", xp: 4800 },
  { name: "CISO", xp: 6500 },
  { name: "CISSP Material", xp: 10000 },
];

const PORTS = [
  { port: "20/21", protocol: "FTP", desc: "File Transfer Protocol (data/control)" },
  { port: "22", protocol: "SSH/SCP/SFTP", desc: "Secure Shell, encrypted remote access" },
  { port: "23", protocol: "Telnet", desc: "Unencrypted remote access (insecure)" },
  { port: "25", protocol: "SMTP", desc: "Simple Mail Transfer Protocol" },
  { port: "53", protocol: "DNS", desc: "Domain Name System (TCP & UDP)" },
  { port: "67/68", protocol: "DHCP", desc: "Dynamic Host Configuration Protocol" },
  { port: "69", protocol: "TFTP", desc: "Trivial File Transfer Protocol (UDP)" },
  { port: "80", protocol: "HTTP", desc: "Hypertext Transfer Protocol" },
  { port: "88", protocol: "Kerberos", desc: "Authentication protocol" },
  { port: "110", protocol: "POP3", desc: "Post Office Protocol v3" },
  { port: "119", protocol: "NNTP", desc: "Network News Transfer Protocol" },
  { port: "123", protocol: "NTP", desc: "Network Time Protocol (UDP)" },
  { port: "143", protocol: "IMAP", desc: "Internet Message Access Protocol" },
  { port: "161/162", protocol: "SNMP", desc: "Simple Network Management Protocol" },
  { port: "389", protocol: "LDAP", desc: "Lightweight Directory Access Protocol" },
  { port: "443", protocol: "HTTPS", desc: "HTTP over TLS/SSL" },
  { port: "445", protocol: "SMB", desc: "Server Message Block (file sharing)" },
  { port: "465/587", protocol: "SMTPS", desc: "SMTP Secure / SMTP with STARTTLS" },
  { port: "514", protocol: "Syslog", desc: "System logging protocol (UDP)" },
  { port: "636", protocol: "LDAPS", desc: "LDAP over SSL/TLS" },
  { port: "993", protocol: "IMAPS", desc: "IMAP over SSL/TLS" },
  { port: "995", protocol: "POP3S", desc: "POP3 over SSL/TLS" },
  { port: "1433", protocol: "MS-SQL", desc: "Microsoft SQL Server" },
  { port: "1723", protocol: "PPTP", desc: "Point-to-Point Tunneling Protocol" },
  { port: "3306", protocol: "MySQL", desc: "MySQL database" },
  { port: "3389", protocol: "RDP", desc: "Remote Desktop Protocol" },
  { port: "5060/5061", protocol: "SIP", desc: "Session Initiation Protocol" },
  { port: "6514", protocol: "Syslog TLS", desc: "Encrypted syslog" },
  { port: "8080", protocol: "HTTP Alt", desc: "Common HTTP proxy/alt port" },
];

/* ----------------------------------------------------------
   CHAPTER DATA
   ---------------------------------------------------------- */
const CHAPTERS = [
  {
    id: 1,
    title: "General Security Concepts",
    weight: "12%",
    color: "#16a34a",
    sections: [
      {
        title: "CIA Triad & Security Controls",
        content: `The **CIA Triad** is the foundational model for information security. Every security control, policy, and architecture decision maps back to one or more of these three pillars.

**Confidentiality** ensures that data is accessible only to authorized individuals. Encryption (AES-256, RSA), access control lists (ACLs), and data classification schemes all enforce confidentiality. A breach of confidentiality means unauthorized disclosure, such as a database exfiltration or shoulder surfing attack.

**Integrity** guarantees that data has not been altered in an unauthorized way. Hashing algorithms (SHA-256, SHA-3) produce fixed-length digests that change if even one bit is modified. Digital signatures combine hashing with asymmetric encryption to prove both integrity and non-repudiation. File integrity monitoring (FIM) tools like AIDE or Tripwire continuously verify that critical system files remain unchanged.

**Availability** means that systems and data are accessible when needed by authorized users. Redundancy, failover clusters, load balancers, and disaster recovery plans all support availability. Denial-of-service attacks directly target this pillar.

Security controls are categorized by **function**: preventive (firewalls, encryption), detective (IDS, log monitoring), corrective (patching, restoring backups), deterrent (warning banners, security cameras), compensating (temporary measures when primary controls are impractical), and directive (policies, acceptable use agreements).

Controls are also categorized by **type**: technical/logical (software and hardware mechanisms), managerial/administrative (policies, procedures, training), operational (day-to-day procedures performed by people), and physical (locks, fences, badge readers).

A single vulnerability may require multiple overlapping controls, known as **defense in depth** or layered security.

**Exam trap:** Do not confuse compensating controls with corrective controls. A compensating control is an alternative control used when the primary control is not feasible. A corrective control fixes issues after an incident has occurred.`
      },
      {
        title: "Zero Trust & Defense in Depth",
        content: `**Zero Trust** is a security model built on the principle of "never trust, always verify." Unlike perimeter-based security that implicitly trusts internal traffic, Zero Trust treats every access request as potentially hostile regardless of source location.

The core tenets of Zero Trust include:

• **Verify explicitly** -- always authenticate and authorize based on all available data points including identity, location, device health, data classification, and anomalies.
• **Use least-privilege access** -- limit user access with just-in-time (JIT) and just-enough-access (JEA) policies, risk-based adaptive policies, and data protection.
• **Assume breach** -- minimize blast radius through micro-segmentation, end-to-end encryption, and continuous monitoring. Use analytics to detect threats and improve defenses.

The **control plane** in Zero Trust handles the policy decisions: adaptive identity verification, threat scope reduction, policy-driven access control, and policy engine/administrator functions. The **data plane** handles the actual traffic flow through policy enforcement points.

**Defense in Depth** layers multiple security controls so that if one fails, others still protect the asset. Typical layers include:

• Physical security (badges, mantraps, cameras)
• Network security (firewalls, IDS/IPS, segmentation)
• Host security (endpoint detection, anti-malware, patching)
• Application security (input validation, WAF, code review)
• Data security (encryption, DLP, access controls)

**Gap analysis** compares your current security posture against a desired state or framework baseline, identifying where controls are missing or insufficient. Organizations use gap analyses when adopting frameworks like NIST CSF or ISO 27001.

**Exam trap:** Zero Trust does not mean "block everything." It means every request must be authenticated, authorized, and continuously validated. Internal network traffic is not automatically trusted, but legitimate access is still granted after verification.`
      },
      {
        title: "Authentication & Authorization",
        content: `**Authentication** verifies identity -- proving you are who you claim to be. **Authorization** determines what an authenticated entity is allowed to do. **Accounting** (the third A in AAA) tracks what actions were performed and when.

**Multi-factor authentication (MFA)** combines two or more distinct factors:

• **Something you know** -- passwords, PINs, security questions
• **Something you have** -- smart cards, hardware tokens, authenticator apps (TOTP/HOTP)
• **Something you are** -- fingerprints, facial recognition, iris scans (biometrics)
• **Somewhere you are** -- geolocation, GPS data
• **Something you do** -- typing patterns, gait analysis (behavioral biometrics)

**Password best practices** per NIST SP 800-63B: minimum 8 characters (prefer longer passphrases), check against breached password lists, do not require periodic rotation unless compromise is suspected, do not require arbitrary complexity rules that encourage predictable patterns.

**Access control models** define how permissions are assigned:

• **Role-Based Access Control (RBAC)** -- permissions assigned to roles, users assigned to roles. Most common in enterprise.
• **Rule-Based Access Control** -- access determined by predefined rules (like firewall ACLs).
• **Attribute-Based Access Control (ABAC)** -- uses attributes (user dept, time of day, resource classification) to make dynamic decisions.
• **Mandatory Access Control (MAC)** -- labels and clearances dictate access; used in military/government (e.g., SELinux).
• **Discretionary Access Control (DAC)** -- resource owners control permissions. Common in Windows NTFS.

**Federation** allows identity sharing across organizations using protocols like **SAML** (XML-based, enterprise SSO), **OAuth 2.0** (authorization framework, uses tokens), and **OpenID Connect** (authentication layer on top of OAuth).

**Exam trap:** OAuth is an authorization framework, not an authentication protocol. OpenID Connect adds the authentication layer on top of OAuth 2.0. The exam frequently tests this distinction.`
      }
    ],
    flashcards: [
      { q: "What are the three components of the CIA Triad?", a: "Confidentiality, Integrity, and Availability" },
      { q: "Which security control type provides an alternative when the primary control is not feasible?", a: "Compensating control" },
      { q: "What is the core principle of Zero Trust?", a: "Never trust, always verify -- every access request is authenticated and authorized regardless of network location" },
      { q: "Name the two planes in Zero Trust architecture.", a: "Control plane (policy decisions) and Data plane (traffic enforcement)" },
      { q: "What does defense in depth mean?", a: "Layering multiple security controls so that if one fails, others still protect the asset" },
      { q: "Which factor category does a hardware token belong to?", a: "Something you have" },
      { q: "What access control model assigns permissions to roles rather than individual users?", a: "Role-Based Access Control (RBAC)" },
      { q: "Which protocol is an authorization framework, not an authentication protocol?", a: "OAuth 2.0" },
      { q: "What does ABAC use to make access decisions?", a: "Attributes such as user department, time of day, resource classification, and location" },
      { q: "Per NIST SP 800-63B, should organizations require periodic password rotation?", a: "No -- only rotate passwords when compromise is suspected" },
      { q: "What is non-repudiation?", a: "Assurance that someone cannot deny having performed an action, typically achieved through digital signatures" },
      { q: "What type of control is a security camera?", a: "Deterrent (and also detective, as it can record evidence)" }
    ]
  },
  {
    id: 2,
    title: "Threats, Vulnerabilities & Mitigations",
    weight: "22%",
    color: "#f97316",
    sections: [
      {
        title: "Social Engineering Attacks",
        content: `**Social engineering** exploits human psychology rather than technical vulnerabilities. It is consistently the most effective initial attack vector because it bypasses technical controls by targeting people.

**Phishing** is the most common social engineering attack. Variants include:

• **Spear phishing** -- targeted at specific individuals using personalized information gathered from reconnaissance.
• **Whaling** -- spear phishing aimed at executives or high-value targets (CEO, CFO).
• **Vishing** -- voice phishing conducted over phone calls; attackers impersonate IT support, banks, or government.
• **Smishing** -- phishing via SMS text messages with malicious links.
• **Business Email Compromise (BEC)** -- attackers compromise or spoof executive email accounts to authorize fraudulent wire transfers or data disclosure.

**Pretexting** involves creating a fabricated scenario to engage the victim. The attacker assumes a false identity (IT technician, auditor) and builds trust over time. Unlike phishing which casts a wide net, pretexting involves sustained interaction.

**Other social engineering techniques:**

• **Watering hole** -- compromise a website frequently visited by the target group.
• **Typosquatting** -- registering domains similar to legitimate ones (gogle.com instead of google.com).
• **Brand impersonation** -- creating fake websites or communications that mimic trusted brands.
• **Tailgating/piggybacking** -- following an authorized person through a secured door. Tailgating is without the person's knowledge; piggybacking is with their consent.
• **Shoulder surfing** -- observing someone entering credentials or sensitive data.
• **Dumpster diving** -- searching through discarded materials for sensitive information.

**Influence principles** (Cialdini): authority, urgency/scarcity, social proof, familiarity/liking, intimidation, and consensus. Attackers leverage these to pressure victims into acting without thinking.

**Exam trap:** Tailgating and piggybacking are different. Tailgating is unauthorized entry without the other person's awareness. Piggybacking is when the authorized person knowingly allows entry. The exam tests this distinction.`
      },
      {
        title: "Malware Types & Indicators",
        content: `**Malware** is software designed to damage, disrupt, or gain unauthorized access to systems. Understanding malware types and their indicators of compromise (IoCs) is critical for detection and response.

**Ransomware** encrypts victim files and demands payment for the decryption key. Modern ransomware uses **double extortion** (encrypt and exfiltrate) and sometimes **triple extortion** (add DDoS threats or contact victims' customers). Key indicators: unusual file encryption activity, ransom notes appearing, .encrypted or .locked file extensions.

**Trojans** disguise themselves as legitimate software. A **Remote Access Trojan (RAT)** gives attackers persistent backdoor access. Indicators: unexpected outbound connections, new listening ports, processes masquerading as system services.

**Worms** self-replicate across networks without user interaction, unlike viruses which require a host file. Indicators: sudden network bandwidth spikes, multiple systems showing identical infections simultaneously.

**Rootkits** embed deep in the OS or firmware to hide malicious activity. Kernel-level rootkits are extremely difficult to detect because they modify the OS itself. Boot-level rootkits (bootkits) infect the master boot record. Detection requires out-of-band scanning or secure boot verification.

**Keyloggers** record keystrokes to capture credentials and sensitive data. Can be software-based or physical hardware devices inserted between keyboard and computer.

**Spyware and bloatware** -- spyware monitors user activity and transmits data to attackers; bloatware is unwanted pre-installed software that wastes resources and may introduce vulnerabilities.

**Fileless malware** operates entirely in memory, leveraging legitimate system tools (PowerShell, WMI) to execute attacks. It leaves minimal forensic footprint on disk, making traditional antivirus ineffective. Detection requires behavioral analysis and memory forensics.

**Indicators of compromise (IoCs)** include: account lockouts, impossible travel logins, concurrent session anomalies, unexpected resource consumption, blocked content alerts, missing logs, and documented attack signatures.

**Exam trap:** Viruses require a host file and user action to spread. Worms self-replicate across networks without user interaction. A Trojan does not self-replicate at all -- it relies on social engineering to get installed.`
      },
      {
        title: "Application & Network Attacks",
        content: `**Injection attacks** exploit applications that fail to validate user input:

• **SQL injection (SQLi)** -- inserting SQL commands into input fields to query or modify databases. A query like ' OR 1=1-- can bypass authentication. Mitigated by parameterized queries and stored procedures.
• **Cross-site scripting (XSS)** -- injecting malicious scripts into web pages. **Stored XSS** persists in the database; **Reflected XSS** is embedded in a URL; **DOM-based XSS** manipulates the page's DOM. Mitigated by output encoding and Content Security Policy headers.
• **Cross-site request forgery (CSRF)** -- tricks authenticated users into making unintended requests. Mitigated with anti-CSRF tokens.
• **LDAP injection** -- manipulating LDAP queries to access directory information.
• **XML injection/XXE** -- exploiting XML parsers to read local files or perform SSRF.

**Buffer overflow** occurs when data exceeds the allocated memory buffer, potentially overwriting adjacent memory with malicious code. Stack-based overflows are most common. Mitigations include ASLR (Address Space Layout Randomization), DEP (Data Execution Prevention), and stack canaries.

**Network attacks:**

• **DDoS (Distributed Denial of Service)** -- overwhelming a target with traffic from many sources. Types include volumetric (bandwidth saturation), protocol (SYN flood, Smurf), and application-layer (HTTP flood).
• **DNS poisoning** -- corrupting DNS cache to redirect users to malicious sites.
• **ARP poisoning** -- sending spoofed ARP messages to redirect traffic through the attacker (enables man-in-the-middle).
• **Man-in-the-middle (on-path attack)** -- intercepting communication between two parties. SSL stripping downgrades HTTPS to HTTP.
• **Replay attack** -- capturing and retransmitting valid authentication data. Prevented by timestamps, nonces, and session tokens.
• **Pass-the-hash** -- using stolen password hashes to authenticate without knowing the plaintext password.

**Exam trap:** SQL injection is mitigated by parameterized queries (prepared statements), NOT by input filtering alone. While input validation helps as defense in depth, parameterized queries are the primary defense because they separate code from data.`
      }
    ],
    flashcards: [
      { q: "What is spear phishing?", a: "A targeted phishing attack directed at specific individuals using personalized information from reconnaissance" },
      { q: "What is the difference between tailgating and piggybacking?", a: "Tailgating is following someone through a door without their knowledge; piggybacking is with their knowing consent" },
      { q: "How does ransomware double extortion work?", a: "Attackers both encrypt victim data and exfiltrate it, threatening to publish if ransom is not paid" },
      { q: "What makes fileless malware difficult to detect?", a: "It operates entirely in memory using legitimate system tools, leaving minimal disk artifacts" },
      { q: "How does a worm differ from a virus?", a: "A worm self-replicates across networks without user interaction; a virus requires a host file and user action" },
      { q: "What is the primary mitigation for SQL injection?", a: "Parameterized queries (prepared statements) that separate code from data" },
      { q: "What type of XSS is stored in the database and served to all visitors?", a: "Stored (persistent) XSS" },
      { q: "What does ARP poisoning enable?", a: "Man-in-the-middle attacks by sending spoofed ARP messages to redirect traffic through the attacker" },
      { q: "What is a watering hole attack?", a: "Compromising a website frequently visited by the target group to infect their systems" },
      { q: "What are the three types of DDoS attacks?", a: "Volumetric (bandwidth), protocol (SYN flood, Smurf), and application-layer (HTTP flood)" },
      { q: "What is a buffer overflow?", a: "An attack where data exceeds allocated memory, potentially overwriting adjacent memory with malicious code" },
      { q: "What is a replay attack and how is it prevented?", a: "Capturing and retransmitting valid authentication data; prevented by timestamps, nonces, and session tokens" }
    ]
  },
  {
    id: 3,
    title: "Security Architecture",
    weight: "18%",
    color: "#58a6ff",
    sections: [
      {
        title: "Network Security Design",
        content: `Network security architecture defines how traffic flows, where controls are placed, and how segments are isolated to minimize attack surface.

**Firewalls** are the primary network gatekeepers:

• **Packet filtering** -- examines headers (IP, port, protocol) against ACL rules. Fast but no state awareness.
• **Stateful inspection** -- tracks connection states (SYN, SYN-ACK, established). Understands session context.
• **Next-Generation Firewall (NGFW)** -- adds application awareness, deep packet inspection (DPI), intrusion prevention, and TLS inspection. Can make decisions based on application identity, not just port numbers.
• **Web Application Firewall (WAF)** -- specifically protects web applications from attacks like SQLi, XSS, and CSRF. Operates at Layer 7.

**Network segmentation** divides the network into isolated zones:

• **DMZ (Demilitarized Zone)** -- a perimeter network hosting public-facing services (web servers, email gateways) isolated from the internal network.
• **VLANs** -- logically segment the network at Layer 2. Devices on different VLANs cannot communicate without a router or Layer 3 switch.
• **Micro-segmentation** -- granular segmentation often using software-defined networking (SDN) to create per-workload security policies. Critical for Zero Trust implementation.

**Intrusion Detection/Prevention Systems:**

• **IDS** monitors and alerts on suspicious activity. Can be network-based (NIDS) or host-based (HIDS).
• **IPS** sits inline and can actively block malicious traffic in real time.
• Detection methods: **signature-based** (known patterns, fast but misses zero-days), **anomaly-based** (baseline deviations, catches novel attacks but higher false positives), **heuristic** (behavioral rules).

**VPN technologies** create encrypted tunnels: **IPsec** (Layer 3, tunnel and transport modes), **SSL/TLS VPN** (Layer 4-7, browser-based), **split tunnel** (only corporate traffic through VPN) vs **full tunnel** (all traffic through VPN).

**Exam trap:** An IDS only monitors and alerts -- it does not block traffic. An IPS sits inline and can actively block malicious traffic. If the question says "automatically drops malicious packets," the answer is IPS, not IDS.`
      },
      {
        title: "Cloud & Virtualization Security",
        content: `Cloud computing introduces shared responsibility models where security duties are split between the provider and customer.

**Cloud service models and responsibility:**

• **IaaS (Infrastructure as a Service)** -- provider manages physical infrastructure; customer manages OS, applications, and data. Examples: AWS EC2, Azure VMs. Customer has the most responsibility.
• **PaaS (Platform as a Service)** -- provider manages infrastructure and OS; customer manages applications and data. Examples: Azure App Service, Google App Engine.
• **SaaS (Software as a Service)** -- provider manages everything; customer manages data and access. Examples: Microsoft 365, Salesforce. Customer has the least responsibility.

**Cloud deployment models:** public (shared multi-tenant infrastructure), private (dedicated single-tenant), hybrid (combination), and community (shared by organizations with common concerns).

**Virtualization security concerns:**

• **VM escape** -- an attacker breaks out of a virtual machine to access the hypervisor or other VMs. This is the most critical virtualization threat.
• **VM sprawl** -- uncontrolled proliferation of virtual machines leading to unpatched, forgotten, or misconfigured VMs.
• **Resource reuse** -- sensitive data remaining in memory or storage after VM deallocation.

**Containerization** packages applications with their dependencies. Containers share the host OS kernel, making them lighter than VMs but with a different security profile. Container-specific risks include image vulnerabilities, insecure registries, and container breakout.

**Cloud security controls:**

• **CASB (Cloud Access Security Broker)** -- sits between users and cloud services to enforce security policies, visibility, compliance, and threat protection.
• **SWG (Secure Web Gateway)** -- filters web traffic, enforces acceptable use, and blocks malicious content.
• **SASE (Secure Access Service Edge)** -- converges networking (SD-WAN) and security (CASB, SWG, ZTNA, FWaaS) into a cloud-delivered service.

**Exam trap:** In IaaS, the customer is responsible for patching the operating system. In PaaS, the cloud provider handles OS patching. In SaaS, the provider handles nearly everything. The shared responsibility model shifts more responsibility to the provider as you move from IaaS to SaaS.`
      },
      {
        title: "Resilience & Recovery",
        content: `**Resilience** is the ability of systems to withstand and recover from disruptions. Security architecture must plan for failure with defined recovery objectives and redundancy strategies.

**Key metrics:**

• **RTO (Recovery Time Objective)** -- the maximum acceptable time to restore operations after a disruption. "How long can we be down?"
• **RPO (Recovery Point Objective)** -- the maximum acceptable data loss measured in time. "How much data can we afford to lose?" An RPO of 4 hours means backups must occur at least every 4 hours.
• **MTTR (Mean Time to Repair)** -- average time to fix a failed component.
• **MTBF (Mean Time Between Failures)** -- average time between system failures; measures reliability.

**Redundancy strategies:**

• **RAID** -- disk redundancy. RAID 1 (mirroring), RAID 5 (striping with parity, needs minimum 3 disks, tolerates 1 failure), RAID 6 (double parity, tolerates 2 failures), RAID 10 (mirroring + striping).
• **Geographic dispersal** -- distributing systems across multiple physical locations to survive regional disasters.
• **Multi-cloud** -- using multiple cloud providers to avoid single-provider dependency and outages.
• **Load balancing** -- distributing traffic across multiple servers for performance and fault tolerance.

**Backup types:**

• **Full** -- complete copy of all data. Longest backup time, fastest restore.
• **Incremental** -- only data changed since the last backup of any type. Fastest backup, longest restore (requires full + all incrementals).
• **Differential** -- all data changed since the last full backup. Moderate backup time, faster restore than incremental (requires full + latest differential).
• **Snapshot** -- point-in-time copy of a VM or volume, often copy-on-write.

**Site types for disaster recovery:** hot site (fully operational duplicate, immediate failover), warm site (hardware in place, needs data/config, hours to activate), cold site (empty facility, days to weeks to activate).

**Exam trap:** Incremental backups back up data changed since the LAST backup of any type. Differential backups back up data changed since the LAST FULL backup. This distinction determines restore procedures and is heavily tested.`
      }
    ],
    flashcards: [
      { q: "What is the key difference between an IDS and an IPS?", a: "IDS monitors and alerts only; IPS sits inline and can actively block malicious traffic" },
      { q: "What is micro-segmentation?", a: "Granular network segmentation using SDN to create per-workload security policies, critical for Zero Trust" },
      { q: "In which cloud model does the customer have the MOST security responsibility?", a: "IaaS -- the customer manages OS, applications, data, and runtime" },
      { q: "What is VM escape?", a: "An attacker breaks out of a virtual machine to access the hypervisor or other VMs on the host" },
      { q: "What does a CASB do?", a: "Sits between users and cloud services to enforce security policies, provide visibility, and ensure compliance" },
      { q: "What is the difference between RTO and RPO?", a: "RTO is max acceptable downtime; RPO is max acceptable data loss measured in time" },
      { q: "Which RAID level uses mirroring and tolerates one disk failure with minimum 2 disks?", a: "RAID 1" },
      { q: "What backup type copies only data changed since the last FULL backup?", a: "Differential backup" },
      { q: "What is a hot site?", a: "A fully operational duplicate facility that allows immediate failover during a disaster" },
      { q: "What does SASE converge?", a: "Networking (SD-WAN) and security services (CASB, SWG, ZTNA, FWaaS) into a single cloud-delivered model" },
      { q: "What is the purpose of a DMZ?", a: "A perimeter network that hosts public-facing services isolated from the internal network" },
      { q: "What does MTBF measure?", a: "Mean Time Between Failures -- the average time between system failures, indicating reliability" }
    ]
  },
  {
    id: 4,
    title: "Security Operations",
    weight: "28%",
    color: "#a78bfa",
    sections: [
      {
        title: "Monitoring & Alerting",
        content: `Security operations centers (SOCs) rely on continuous monitoring tools and techniques to detect, analyze, and respond to threats in real time.

**SIEM (Security Information and Event Management)** aggregates logs from across the enterprise, correlates events, and generates alerts. Key SIEM functions:

• **Log aggregation** -- collecting logs from firewalls, servers, endpoints, applications, and cloud services into a centralized repository.
• **Correlation** -- linking related events across multiple sources to identify attack patterns. A single failed login is noise; 500 failed logins from one IP followed by a success is an attack.
• **Alerting** -- generating notifications based on rules, thresholds, or anomaly detection.
• **Dashboards and reporting** -- real-time visualization and compliance reporting.

**SOAR (Security Orchestration, Automation, and Response)** extends SIEM by automating incident response workflows through playbooks. When a SIEM alert triggers, SOAR can automatically isolate a host, block an IP, create tickets, and notify analysts.

**Vulnerability management** is the ongoing process of:

• **Vulnerability scanning** -- using tools like Nessus, Qualys, or OpenVAS to identify known vulnerabilities. Credentialed scans provide deeper results than uncredentialed scans.
• **CVSS (Common Vulnerability Scoring System)** -- rates vulnerability severity from 0.0 to 10.0. Critical: 9.0-10.0, High: 7.0-8.9, Medium: 4.0-6.9, Low: 0.1-3.9.
• **CVE (Common Vulnerabilities and Exposures)** -- a standard identifier for known vulnerabilities (e.g., CVE-2024-1234).
• **Patch management** -- testing and deploying patches on a defined schedule with emergency procedures for critical vulnerabilities.

**Endpoint Detection and Response (EDR)** provides continuous monitoring of endpoints, behavioral analysis, threat detection, and automated response capabilities. Unlike traditional antivirus, EDR can detect fileless attacks and lateral movement.

**Network monitoring:** NetFlow/sFlow for traffic analysis, packet capture (pcap) for deep inspection, protocol analyzers (Wireshark), and bandwidth monitors.

**Exam trap:** A vulnerability scan identifies known weaknesses but does NOT exploit them. A penetration test actively attempts to exploit vulnerabilities. Vulnerability scans are passive identification; pen tests are active exploitation. Do not confuse the two.`
      },
      {
        title: "Incident Response Process",
        content: `**Incident response (IR)** is a structured approach to handling security breaches and attacks. Every organization needs an IR plan tested through tabletop exercises before an incident occurs.

The **NIST SP 800-61** incident response lifecycle has four phases:

**1. Preparation** -- the most important phase. Includes developing IR policies and procedures, building the IR team with defined roles (IR lead, forensic analyst, communications), setting up communication channels, deploying monitoring tools, and conducting tabletop exercises and simulations.

**2. Detection and Analysis** -- identifying that an incident has occurred and determining its scope. Sources include SIEM alerts, IDS/IPS notifications, user reports, and threat intelligence feeds. Key activities: validate the incident, determine severity/classification, document timeline, and identify affected systems.

**3. Containment, Eradication, and Recovery:**
• **Containment** -- limit the damage. Short-term: isolate affected systems (network quarantine). Long-term: apply temporary fixes while building permanent solutions.
• **Eradication** -- remove the threat entirely. Delete malware, close vulnerabilities, reset compromised credentials, rebuild affected systems if necessary.
• **Recovery** -- restore systems to normal operation. Restore from clean backups, verify system integrity, monitor for re-infection, gradually restore services.

**4. Post-Incident Activity** -- also called lessons learned. Conduct a formal review within days of the incident. Document root cause, what worked and what did not, timeline accuracy, and recommendations for improvement. Update IR procedures based on findings.

**Escalation and communication:** IR plans must define when and how to escalate (to management, legal, law enforcement, regulators). Chain of custody must be maintained for any evidence that may be used in legal proceedings.

**Exam trap:** The preparation phase is considered the MOST important phase of incident response because it determines how effectively an organization can handle all subsequent phases. Do not pick detection or containment as the most critical phase.`
      },
      {
        title: "Digital Forensics & Log Management",
        content: `**Digital forensics** is the process of collecting, preserving, analyzing, and presenting digital evidence in a manner that is legally admissible.

**Order of volatility** determines evidence collection priority (most volatile first):

• CPU registers and cache (most volatile)
• RAM / running processes / network connections
• Disk (HDD/SSD) contents
• Remote logging and monitoring data
• Backup media / archival data (least volatile)

**Forensic procedures:**

• **Legal hold** -- a directive to preserve all relevant data when litigation is anticipated. Overrides normal data retention/deletion policies.
• **Chain of custody** -- documents who handled evidence, when, where, and what they did. Any break in the chain can render evidence inadmissible.
• **Imaging** -- creating a bit-for-bit forensic copy (image) of a drive. Use write blockers to prevent modification of the original. Verify with hash values (MD5/SHA-256) to prove the copy is identical.
• **Evidence preservation** -- original evidence must never be analyzed directly. Work only on forensic copies.

**Log management** is essential for both monitoring and forensics:

• **Syslog** -- standard logging protocol (UDP 514 for traditional, TCP 6514 for TLS-encrypted). Severity levels from 0 (Emergency) to 7 (Debug).
• **Windows Event Logs** -- Security (logon events, privilege use), System (service failures), and Application logs. Accessed via Event Viewer.
• **Centralized logging** -- forward all logs to a secured, tamper-evident central repository. Essential for correlation and to prevent attackers from deleting local logs.
• **Log retention** -- define retention periods based on regulatory requirements and organizational policy. Common: 90 days online, 1 year archived.

**NTP (Network Time Protocol)** synchronization across all systems is critical. Without consistent timestamps, correlating events across systems during an investigation is nearly impossible.

**Exam trap:** Evidence must always be collected in order of volatility, starting with the MOST volatile (CPU registers, RAM) because this data disappears first when a system is powered down. Disk forensics comes after volatile data collection.`
      }
    ],
    flashcards: [
      { q: "What does a SIEM do?", a: "Aggregates logs from across the enterprise, correlates events, generates alerts, and provides dashboards/reporting" },
      { q: "How does SOAR extend SIEM?", a: "SOAR automates incident response workflows through playbooks, orchestrating actions like host isolation and IP blocking" },
      { q: "What is the difference between a vulnerability scan and a penetration test?", a: "Vulnerability scans passively identify known weaknesses; penetration tests actively attempt to exploit vulnerabilities" },
      { q: "What are the four phases of NIST incident response?", a: "Preparation, Detection & Analysis, Containment/Eradication/Recovery, Post-Incident Activity" },
      { q: "Which incident response phase is considered the most important?", a: "Preparation -- it determines how effectively all other phases are handled" },
      { q: "What is a legal hold?", a: "A directive to preserve all relevant data when litigation is anticipated, overriding normal retention/deletion policies" },
      { q: "What is the correct order of volatility for evidence collection?", a: "CPU registers/cache, RAM/processes, disk contents, remote logs, backup/archival media (most to least volatile)" },
      { q: "Why are write blockers used in forensics?", a: "To prevent any modification of the original evidence during imaging, preserving integrity" },
      { q: "What CVSS score range is considered Critical?", a: "9.0 to 10.0" },
      { q: "What is chain of custody?", a: "Documentation of who handled evidence, when, where, and what they did -- ensures legal admissibility" },
      { q: "What port does encrypted syslog (syslog over TLS) use?", a: "TCP port 6514" },
      { q: "Why is NTP synchronization critical for security operations?", a: "Without consistent timestamps across systems, correlating events during incident investigation is nearly impossible" }
    ]
  },
  {
    id: 5,
    title: "Security Program Management",
    weight: "20%",
    color: "#f472b6",
    sections: [
      {
        title: "Risk Management Frameworks",
        content: `**Risk management** is the process of identifying, assessing, and controlling threats to an organization's assets. Security decisions should always be driven by risk analysis.

**Risk assessment types:**

• **Qualitative** -- subjective analysis using categories (High/Medium/Low) based on likelihood and impact. Uses risk matrices and expert judgment. Faster but less precise.
• **Quantitative** -- assigns monetary values. Key formulas:
  - **SLE (Single Loss Expectancy)** = Asset Value x Exposure Factor
  - **ALE (Annual Loss Expectancy)** = SLE x ARO (Annual Rate of Occurrence)
  - Example: Server worth $50,000 with 30% exposure factor = $15,000 SLE. If it occurs twice per year: ALE = $30,000.

**Risk treatment options:**

• **Mitigate/reduce** -- implement controls to reduce likelihood or impact (most common).
• **Transfer/share** -- shift risk to a third party through insurance or contracts.
• **Accept** -- acknowledge the risk and proceed (when cost of mitigation exceeds potential loss).
• **Avoid** -- eliminate the activity that creates the risk entirely.

**Key frameworks:**

• **NIST Risk Management Framework (RMF)** -- seven steps: Prepare, Categorize, Select, Implement, Assess, Authorize, Monitor. Mandatory for US federal agencies.
• **NIST Cybersecurity Framework (CSF)** -- five functions: Identify, Protect, Detect, Respond, Recover. Voluntary and widely adopted across industries.
• **ISO 27001** -- international standard for Information Security Management Systems (ISMS). Requires formal certification audit.
• **ISO 27002** -- provides detailed implementation guidance for ISO 27001 controls.
• **CIS Controls** -- prioritized set of cybersecurity best practices; good starting point for organizations.
• **SOC 2** -- audit framework for service providers, covering security, availability, processing integrity, confidentiality, and privacy (Trust Services Criteria).

**Exam trap:** NIST CSF is voluntary and applicable to any organization. NIST RMF is mandatory for US federal agencies. The exam frequently asks which framework is required versus recommended. Also remember: ALE = SLE x ARO is a formula you must know.`
      },
      {
        title: "Compliance & Privacy",
        content: `**Compliance** means adhering to laws, regulations, industry standards, and contractual obligations. Non-compliance can result in fines, legal action, reputational damage, and loss of business.

**Key regulations:**

• **GDPR (General Data Protection Regulation)** -- EU regulation protecting personal data of EU residents. Applies globally to any organization processing EU data. Key rights: right to access, right to erasure (right to be forgotten), data portability, breach notification within 72 hours. Fines up to 4% of global annual revenue or 20 million euros.
• **HIPAA (Health Insurance Portability and Accountability Act)** -- US regulation protecting health information (PHI). Requires administrative, physical, and technical safeguards. The Security Rule mandates protections for electronic PHI (ePHI).
• **PCI DSS (Payment Card Industry Data Security Standard)** -- contractual requirement for organizations handling credit card data. 12 requirements covering network security, encryption, access control, monitoring, and testing. Not a law but enforced through card brand contracts.
• **SOX (Sarbanes-Oxley Act)** -- US law requiring internal controls over financial reporting for public companies.
• **CCPA/CPRA (California Consumer Privacy Act/Rights Act)** -- gives California residents rights over personal data, including right to know, delete, and opt-out of sale.

**Data roles and responsibilities:**

• **Data owner** -- senior management responsible for data classification and policy (typically a VP or director).
• **Data steward** -- ensures data quality and compliance with policies on a day-to-day basis.
• **Data custodian** -- handles technical implementation of data protection (IT staff who manage backups, encryption).
• **Data processor** -- third party that processes data on behalf of the data controller.
• **Data controller** -- determines why and how personal data is processed.

**Data classification levels** (government): Top Secret, Secret, Confidential, Unclassified. Corporate: Restricted/Confidential, Internal/Private, Public.

**Exam trap:** PCI DSS is NOT a law or government regulation. It is an industry standard enforced through contractual obligations with payment card brands. GDPR IS a law with legal penalties. The exam tests whether you can distinguish regulatory requirements from contractual/industry standards.`
      },
      {
        title: "Security Awareness Training",
        content: `**Security awareness training** transforms employees from vulnerabilities into active defenders. Human error remains the leading cause of security breaches, making training a critical control.

**Training program components:**

• **Onboarding training** -- mandatory security orientation for all new employees covering acceptable use policies, password requirements, data handling, and reporting procedures.
• **Recurring training** -- annual or semi-annual refresher training to address new threats and reinforce policies. Should be updated regularly to remain relevant.
• **Role-based training** -- tailored content for specific roles. Developers receive secure coding training (OWASP Top 10). Executives receive targeted awareness about whaling and BEC. IT staff receive technical security training.
• **Phishing simulations** -- send realistic phishing emails to employees and track who clicks. Provides metrics for program effectiveness and identifies users needing additional training. Results should educate, not punish.

**Measuring effectiveness:**

• Click rates on phishing simulations (should decrease over time)
• Reporting rates (employees reporting suspicious emails should increase)
• Incident reduction metrics
• Knowledge assessment scores
• Time to report simulated incidents

**Policy framework supporting awareness:**

• **Acceptable Use Policy (AUP)** -- defines permitted and prohibited use of organizational resources.
• **Clean desk policy** -- requires sensitive materials to be secured when unattended.
• **BYOD (Bring Your Own Device)** -- policies governing personal device use for work, including MDM requirements and data separation.
• **Social media policy** -- guidelines on sharing work-related information online.
• **Data handling policy** -- procedures for classifying, storing, transmitting, and destroying data based on classification level.

**Insider threat indicators:** unusual working hours, accessing systems outside job scope, dissatisfaction/grievances, financial stress, large data transfers, and policy violations. A formal insider threat program combines technical monitoring with behavioral awareness.

**Exam trap:** Phishing simulation results should be used to identify training needs and educate employees, NOT to punish them. A punitive approach discourages reporting of real phishing attempts and creates a culture of fear rather than security awareness.`
      }
    ],
    flashcards: [
      { q: "What is the formula for Annual Loss Expectancy (ALE)?", a: "ALE = SLE x ARO (Single Loss Expectancy times Annual Rate of Occurrence)" },
      { q: "What are the four risk treatment options?", a: "Mitigate (reduce), Transfer (share), Accept, and Avoid" },
      { q: "What are the five functions of NIST CSF?", a: "Identify, Protect, Detect, Respond, Recover" },
      { q: "How long does GDPR require breach notification?", a: "Within 72 hours of becoming aware of a personal data breach" },
      { q: "Is PCI DSS a law or industry standard?", a: "Industry standard enforced through contractual obligations with payment card brands, not a law" },
      { q: "What is the difference between a data owner and a data custodian?", a: "Data owner is senior management responsible for classification/policy; data custodian handles technical implementation (backups, encryption)" },
      { q: "What is the difference between qualitative and quantitative risk assessment?", a: "Qualitative uses subjective categories (High/Med/Low); quantitative assigns monetary values using formulas like SLE and ALE" },
      { q: "What does ISO 27001 certify?", a: "An Information Security Management System (ISMS) through a formal certification audit" },
      { q: "What should phishing simulation results be used for?", a: "Identifying training needs and educating employees, NOT punishing them" },
      { q: "What is the role of a data steward?", a: "Ensures data quality and compliance with policies on a day-to-day basis" },
      { q: "What HIPAA rule mandates protections for electronic PHI?", a: "The HIPAA Security Rule" },
      { q: "What are the seven steps of NIST RMF?", a: "Prepare, Categorize, Select, Implement, Assess, Authorize, Monitor" }
    ]
  }
];

/* ----------------------------------------------------------
   STYLES (injected via <style>)
   ---------------------------------------------------------- */
const CSS = `
@import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap');

*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

:root {
  --bg: #07090f;
  --card: #0d1117;
  --border: #1a2233;
  --text: #e6edf3;
  --body: #9aa5b1;
  --gold: #f0c000;
  --success: #3fb950;
  --danger: #f85149;
  --warning: #f97316;
  --info: #58a6ff;
}

html { font-size: 16px; }

body {
  font-family: 'Plus Jakarta Sans', -apple-system, sans-serif;
  background: var(--bg);
  color: var(--text);
  min-height: 100dvh;
  overflow-x: hidden;
  -webkit-font-smoothing: antialiased;
}

::-webkit-scrollbar { width: 6px; height: 6px; }
::-webkit-scrollbar-track { background: transparent; }
::-webkit-scrollbar-thumb { background: var(--border); border-radius: 3px; }

/* Animations */
@keyframes fadeIn {
  from { opacity: 0; transform: translateY(12px); }
  to { opacity: 1; transform: translateY(0); }
}

@keyframes floatUp {
  0% { opacity: 1; transform: translateY(0) scale(1); }
  100% { opacity: 0; transform: translateY(-60px) scale(1.2); }
}

@keyframes shake {
  0%, 100% { transform: translateX(0); }
  10%, 30%, 50%, 70%, 90% { transform: translateX(-4px); }
  20%, 40%, 60%, 80% { transform: translateX(4px); }
}

@keyframes pulse {
  0%, 100% { transform: scale(1); }
  50% { transform: scale(1.05); }
}

@keyframes flipIn {
  from { transform: rotateY(90deg); }
  to { transform: rotateY(0deg); }
}

.fade-in { animation: fadeIn 0.35s ease-out both; }
.shake { animation: shake 0.4s ease-in-out; }
.pulse { animation: pulse 0.3s ease-in-out; }

/* Layout */
.app { max-width: 720px; margin: 0 auto; padding: 0 16px 100px; }

/* Sticky Nav */
.top-bar {
  position: sticky;
  top: 0;
  z-index: 100;
  background: rgba(7, 9, 15, 0.85);
  backdrop-filter: blur(12px);
  -webkit-backdrop-filter: blur(12px);
  border-bottom: 1px solid var(--border);
  padding: 12px 16px;
  margin: 0 -16px;
}

.top-bar-inner {
  max-width: 720px;
  margin: 0 auto;
  display: flex;
  align-items: center;
  gap: 12px;
}

.back-btn {
  background: none;
  border: 1px solid var(--border);
  color: var(--body);
  font-size: 14px;
  font-family: inherit;
  padding: 6px 14px;
  border-radius: 8px;
  cursor: pointer;
  min-height: 40px;
  min-width: 40px;
  display: flex;
  align-items: center;
  justify-content: center;
  transition: all 0.2s;
}
.back-btn:hover { border-color: var(--text); color: var(--text); }

.top-title {
  flex: 1;
  font-size: 14px;
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

/* XP Bar */
.xp-bar-wrap {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 14px 16px;
  margin-bottom: 16px;
}

.xp-header {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  margin-bottom: 8px;
}

.xp-level {
  font-size: 14px;
  font-weight: 700;
  color: var(--gold);
}

.xp-numbers {
  font-size: 12px;
  color: var(--body);
  font-family: 'JetBrains Mono', monospace;
}

.xp-track {
  height: 8px;
  background: var(--border);
  border-radius: 4px;
  overflow: hidden;
}

.xp-fill {
  height: 100%;
  background: linear-gradient(90deg, var(--gold), #fde047);
  border-radius: 4px;
  transition: width 0.5s ease;
}

/* Streak */
.streak-row {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 20px;
  font-size: 13px;
  color: var(--body);
}

.streak-count {
  font-weight: 700;
  color: var(--warning);
  font-family: 'JetBrains Mono', monospace;
}

.streak-mult {
  font-family: 'JetBrains Mono', monospace;
  color: var(--gold);
  font-weight: 600;
  font-size: 12px;
  background: rgba(240, 192, 0, 0.1);
  padding: 2px 8px;
  border-radius: 4px;
}

/* Chapter Cards */
.chapter-grid { display: flex; flex-direction: column; gap: 12px; }

.chapter-card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 18px;
  cursor: pointer;
  transition: all 0.2s;
  position: relative;
  overflow: hidden;
}
.chapter-card:hover {
  border-color: rgba(255,255,255,0.15);
  transform: translateY(-1px);
}
.chapter-card::before {
  content: '';
  position: absolute;
  left: 0;
  top: 0;
  bottom: 0;
  width: 4px;
}

.chapter-top {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  margin-bottom: 8px;
}

.chapter-num {
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.5px;
  opacity: 0.7;
}

.chapter-weight {
  font-size: 11px;
  font-family: 'JetBrains Mono', monospace;
  background: rgba(255,255,255,0.06);
  padding: 2px 8px;
  border-radius: 4px;
  color: var(--body);
}

.chapter-title {
  font-size: 17px;
  font-weight: 700;
  margin-bottom: 10px;
  line-height: 1.3;
}

.chapter-meta {
  display: flex;
  gap: 12px;
  font-size: 11px;
  color: var(--body);
}

.chapter-score {
  font-family: 'JetBrains Mono', monospace;
  font-size: 11px;
}

.chapter-progress-track {
  height: 3px;
  background: var(--border);
  border-radius: 2px;
  margin-top: 12px;
  overflow: hidden;
}

.chapter-progress-fill {
  height: 100%;
  border-radius: 2px;
  transition: width 0.5s ease;
}

/* Section Nav */
.section-nav {
  display: flex;
  gap: 6px;
  overflow-x: auto;
  padding: 12px 0;
  -ms-overflow-style: none;
  scrollbar-width: none;
}
.section-nav::-webkit-scrollbar { display: none; }

.section-dot {
  min-width: 40px;
  min-height: 40px;
  display: flex;
  align-items: center;
  justify-content: center;
  border-radius: 50%;
  border: 2px solid var(--border);
  background: transparent;
  color: var(--body);
  font-size: 13px;
  font-weight: 600;
  font-family: 'JetBrains Mono', monospace;
  cursor: pointer;
  transition: all 0.2s;
  flex-shrink: 0;
}
.section-dot.active {
  border-color: var(--info);
  color: var(--text);
  background: rgba(88, 166, 255, 0.12);
}
.section-dot.read {
  border-color: var(--success);
  color: var(--success);
}

/* Content */
.content-area {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 22px 18px;
  margin-bottom: 16px;
  overflow-y: auto;
}

.content-title {
  font-size: 18px;
  font-weight: 700;
  margin-bottom: 16px;
  line-height: 1.3;
}

.content-body { font-size: 14px; line-height: 1.75; color: var(--body); }
.content-body p { margin-bottom: 12px; }
.content-body strong { color: var(--text); font-weight: 600; }
.content-body .bullet { padding-left: 18px; margin-bottom: 4px; position: relative; }
.content-body .bullet::before {
  content: '';
  position: absolute;
  left: 4px;
  top: 10px;
  width: 5px;
  height: 5px;
  border-radius: 50%;
  background: var(--body);
}

.exam-trap {
  border-left: 3px solid var(--danger);
  background: rgba(248, 81, 73, 0.06);
  padding: 12px 16px;
  border-radius: 0 8px 8px 0;
  margin: 16px 0;
  font-size: 13px;
  line-height: 1.65;
}
.exam-trap-label {
  color: var(--danger);
  font-weight: 700;
  font-size: 12px;
  text-transform: uppercase;
  letter-spacing: 0.5px;
  margin-bottom: 4px;
}

/* Buttons */
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-family: inherit;
  font-size: 14px;
  font-weight: 600;
  padding: 12px 24px;
  border-radius: 10px;
  border: none;
  cursor: pointer;
  min-height: 44px;
  transition: all 0.2s;
}

.btn-primary {
  background: var(--gold);
  color: #000;
}
.btn-primary:hover { filter: brightness(1.1); }

.btn-outline {
  background: transparent;
  border: 1px solid var(--border);
  color: var(--text);
}
.btn-outline:hover { border-color: var(--text); }

.btn-success { background: var(--success); color: #000; }
.btn-danger { background: var(--danger); color: #fff; }

.btn-row {
  display: flex;
  gap: 10px;
  margin-top: 16px;
}
.btn-row .btn { flex: 1; }

/* Quiz / Flashcard */
.quiz-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 20px;
}

.quiz-progress {
  font-size: 13px;
  font-family: 'JetBrains Mono', monospace;
  color: var(--body);
}

.lives-display {
  display: flex;
  gap: 6px;
  align-items: center;
}

.life-dot {
  width: 14px;
  height: 14px;
  border-radius: 50%;
  border: 2px solid var(--danger);
  transition: all 0.2s;
}
.life-dot.filled { background: var(--danger); }
.life-dot.empty { background: transparent; }

.flashcard-container {
  perspective: 1000px;
  margin-bottom: 20px;
}

.flashcard {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 16px;
  min-height: 220px;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 30px 24px;
  cursor: pointer;
  transition: transform 0.5s;
  transform-style: preserve-3d;
  position: relative;
}
.flashcard.flipped {
  animation: flipIn 0.4s ease-out;
}

.flashcard-label {
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 1px;
  color: var(--body);
  margin-bottom: 16px;
}

.flashcard-text {
  font-size: 17px;
  font-weight: 600;
  text-align: center;
  line-height: 1.5;
}

.flashcard-hint {
  font-size: 12px;
  color: var(--body);
  margin-top: 20px;
  opacity: 0.6;
}

/* Timer bar */
.timer-wrap {
  margin-bottom: 16px;
}

.timer-track {
  height: 6px;
  background: var(--border);
  border-radius: 3px;
  overflow: hidden;
}

.timer-fill {
  height: 100%;
  border-radius: 3px;
  transition: width 0.1s linear, background-color 0.5s;
}

.timer-text {
  font-size: 12px;
  font-family: 'JetBrains Mono', monospace;
  color: var(--body);
  margin-top: 4px;
  text-align: right;
}

/* Multiple choice */
.mc-options {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin-top: 16px;
}

.mc-btn {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px 18px;
  text-align: left;
  font-family: inherit;
  font-size: 14px;
  color: var(--text);
  cursor: pointer;
  min-height: 44px;
  transition: all 0.2s;
  line-height: 1.4;
}
.mc-btn:hover { border-color: var(--info); background: rgba(88,166,255,0.06); }
.mc-btn.correct { border-color: var(--success); background: rgba(63,185,80,0.1); color: var(--success); }
.mc-btn.wrong { border-color: var(--danger); background: rgba(248,81,73,0.1); color: var(--danger); }
.mc-btn.reveal { border-color: var(--success); background: rgba(63,185,80,0.06); }
.mc-btn:disabled { cursor: default; }

/* Results */
.results-card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 16px;
  padding: 32px 24px;
  text-align: center;
}

.results-score {
  font-size: 56px;
  font-weight: 800;
  font-family: 'JetBrains Mono', monospace;
  margin: 16px 0 8px;
}

.results-label {
  font-size: 14px;
  color: var(--body);
  margin-bottom: 24px;
}

.results-stats {
  display: flex;
  justify-content: center;
  gap: 24px;
  margin-bottom: 24px;
}

.results-stat {
  text-align: center;
}
.results-stat-val {
  font-size: 20px;
  font-weight: 700;
  font-family: 'JetBrains Mono', monospace;
}
.results-stat-label {
  font-size: 11px;
  color: var(--body);
  margin-top: 2px;
}

.pb-badge {
  display: inline-block;
  background: rgba(240, 192, 0, 0.12);
  color: var(--gold);
  font-size: 13px;
  font-weight: 700;
  padding: 6px 16px;
  border-radius: 20px;
  margin-bottom: 20px;
}

/* Port overlay */
.overlay-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(0,0,0,0.7);
  z-index: 200;
  display: flex;
  align-items: flex-end;
  justify-content: center;
  animation: fadeIn 0.2s ease-out;
}

.overlay-panel {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 16px 16px 0 0;
  width: 100%;
  max-width: 720px;
  max-height: 85dvh;
  overflow-y: auto;
  padding: 24px 20px;
}

.overlay-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 16px;
}

.overlay-title {
  font-size: 18px;
  font-weight: 700;
}

.overlay-close {
  background: none;
  border: 1px solid var(--border);
  color: var(--body);
  font-size: 18px;
  width: 36px;
  height: 36px;
  border-radius: 8px;
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: center;
  transition: all 0.2s;
}
.overlay-close:hover { border-color: var(--text); color: var(--text); }

.port-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}

.port-table th {
  text-align: left;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.5px;
  color: var(--body);
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
}

.port-table td {
  padding: 8px 10px;
  border-bottom: 1px solid rgba(26, 34, 51, 0.5);
  color: var(--body);
}

.port-table td:first-child {
  font-family: 'JetBrains Mono', monospace;
  font-weight: 500;
  color: var(--info);
  white-space: nowrap;
}

.port-table td:nth-child(2) {
  font-weight: 600;
  color: var(--text);
}

/* XP Popup */
.xp-popup {
  position: fixed;
  top: 50%;
  left: 50%;
  transform: translate(-50%, -50%);
  font-size: 28px;
  font-weight: 800;
  font-family: 'JetBrains Mono', monospace;
  pointer-events: none;
  z-index: 300;
  animation: floatUp 1s ease-out forwards;
  text-shadow: 0 2px 8px rgba(0,0,0,0.5);
}

/* Home header */
.home-header {
  text-align: center;
  padding: 28px 0 8px;
}
.home-title {
  font-size: 22px;
  font-weight: 800;
  letter-spacing: -0.5px;
  margin-bottom: 4px;
}
.home-sub {
  font-size: 13px;
  color: var(--body);
  margin-bottom: 20px;
}

.port-btn {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 10px 18px;
  font-family: inherit;
  font-size: 13px;
  font-weight: 600;
  color: var(--info);
  cursor: pointer;
  margin-bottom: 20px;
  min-height: 40px;
  transition: all 0.2s;
}
.port-btn:hover { border-color: var(--info); }

.section-title-bar {
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.5px;
  color: var(--body);
  margin-bottom: 8px;
}

/* Speed bonus */
.speed-bonus {
  font-size: 12px;
  font-family: 'JetBrains Mono', monospace;
  color: var(--gold);
  text-align: center;
  margin-top: 6px;
}

/* Responsive */
@media (min-width: 640px) {
  .home-title { font-size: 28px; }
  .chapter-title { font-size: 19px; }
  .flashcard-text { font-size: 19px; }
  .content-area { padding: 28px 24px; }
  .results-score { font-size: 64px; }
}
`;

/* ----------------------------------------------------------
   HELPER FUNCTIONS
   ---------------------------------------------------------- */
function getLevel(xp) {
  let level = LEVELS[0];
  for (let i = LEVELS.length - 1; i >= 0; i--) {
    if (xp >= LEVELS[i].xp) { level = LEVELS[i]; break; }
  }
  const idx = LEVELS.indexOf(level);
  const next = LEVELS[idx + 1];
  const progress = next
    ? ((xp - level.xp) / (next.xp - level.xp)) * 100
    : 100;
  return { name: level.name, idx, xp: level.xp, nextXp: next ? next.xp : level.xp, progress: Math.min(progress, 100) };
}

function getStreakMultiplier(streak) {
  if (streak >= 7) return 2;
  if (streak >= 3) return 1.5;
  return 1;
}

function todayStr() {
  return new Date().toISOString().slice(0, 10);
}

function parseContent(text) {
  const lines = text.trim().split("\n");
  const elements = [];
  let inExamTrap = false;
  let examTrapLines = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    if (line.includes("**Exam trap:**")) {
      inExamTrap = true;
      examTrapLines = [line.replace("**Exam trap:**", "").trim()];
      continue;
    }

    if (inExamTrap) {
      if (line.trim() === "" && i < lines.length - 1 && !lines[i + 1].startsWith(" ") && !lines[i + 1].startsWith("\t")) {
        elements.push({ type: "examtrap", text: examTrapLines.join(" ") });
        inExamTrap = false;
        elements.push({ type: "break" });
      } else {
        examTrapLines.push(line.trim());
      }
      continue;
    }

    if (line.trim().startsWith("\u2022")) {
      elements.push({ type: "bullet", text: line.trim().slice(1).trim() });
    } else if (line.trim() === "") {
      elements.push({ type: "break" });
    } else {
      elements.push({ type: "text", text: line.trim() });
    }
  }

  if (inExamTrap && examTrapLines.length > 0) {
    elements.push({ type: "examtrap", text: examTrapLines.join(" ") });
  }

  return elements;
}

function renderInline(text) {
  const parts = text.split(/(\*\*[^*]+\*\*)/g);
  return parts.map((part, i) => {
    if (part.startsWith("**") && part.endsWith("**")) {
      return React.createElement("strong", { key: i }, part.slice(2, -2));
    }
    return part;
  });
}

function generateMCOptions(correctAnswer, allFlashcards, currentIndex) {
  const others = allFlashcards
    .filter((_, i) => i !== currentIndex)
    .map(f => f.a);
  const shuffled = [...others].sort(() => Math.random() - 0.5);
  const wrongOptions = shuffled.slice(0, 3);
  const options = [...wrongOptions, correctAnswer].sort(() => Math.random() - 0.5);
  return options;
}

function loadState() {
  try {
    const raw = localStorage.getItem("secplus_state");
    if (raw) return JSON.parse(raw);
  } catch (e) {}
  return null;
}

function saveState(state) {
  try {
    localStorage.setItem("secplus_state", JSON.stringify(state));
  } catch (e) {}
}

/* ----------------------------------------------------------
   COMPONENTS
   ---------------------------------------------------------- */

function ContentRenderer({ text }) {
  const elements = parseContent(text);
  return React.createElement("div", { className: "content-body" },
    elements.map((el, i) => {
      if (el.type === "break") return React.createElement("div", { key: i, style: { height: 8 } });
      if (el.type === "bullet") {
        return React.createElement("div", { key: i, className: "bullet" }, renderInline(el.text));
      }
      if (el.type === "examtrap") {
        return React.createElement("div", { key: i, className: "exam-trap" },
          React.createElement("div", { className: "exam-trap-label" }, "Exam Trap"),
          React.createElement("div", null, renderInline(el.text))
        );
      }
      return React.createElement("p", { key: i }, renderInline(el.text));
    })
  );
}

function XPBar({ xp }) {
  const level = getLevel(xp);
  return React.createElement("div", { className: "xp-bar-wrap" },
    React.createElement("div", { className: "xp-header" },
      React.createElement("span", { className: "xp-level" }, level.name),
      React.createElement("span", { className: "xp-numbers" },
        xp + " / " + (level.nextXp === level.xp ? "MAX" : level.nextXp) + " XP"
      )
    ),
    React.createElement("div", { className: "xp-track" },
      React.createElement("div", { className: "xp-fill", style: { width: level.progress + "%" } })
    )
  );
}

function XPPopup({ popup }) {
  if (!popup) return null;
  const color = popup.amount >= 0 ? "var(--gold)" : "var(--danger)";
  const text = (popup.amount >= 0 ? "+" : "") + popup.amount + " XP";
  return React.createElement("div", {
    key: popup.id,
    className: "xp-popup",
    style: { color }
  }, text);
}

function PortOverlay({ onClose }) {
  return React.createElement("div", { className: "overlay-backdrop", onClick: onClose },
    React.createElement("div", {
      className: "overlay-panel",
      onClick: e => e.stopPropagation()
    },
      React.createElement("div", { className: "overlay-header" },
        React.createElement("span", { className: "overlay-title" }, "Common Ports Reference"),
        React.createElement("button", { className: "overlay-close", onClick: onClose }, "X")
      ),
      React.createElement("table", { className: "port-table" },
        React.createElement("thead", null,
          React.createElement("tr", null,
            React.createElement("th", null, "Port"),
            React.createElement("th", null, "Protocol"),
            React.createElement("th", null, "Description")
          )
        ),
        React.createElement("tbody", null,
          PORTS.map((p, i) =>
            React.createElement("tr", { key: i },
              React.createElement("td", null, p.port),
              React.createElement("td", null, p.protocol),
              React.createElement("td", null, p.desc)
            )
          )
        )
      )
    )
  );
}

/* ----------------------------------------------------------
   MAIN APP
   ---------------------------------------------------------- */
function App() {
  const saved = loadState();

  const [view, setView] = useState("home");
  const [chapterIdx, setChapterIdx] = useState(0);
  const [sectionIdx, setSectionIdx] = useState(0);
  const [mode, setMode] = useState(null); // "quiz" | "timed"
  const [currentCard, setCurrentCard] = useState(0);
  const [flipped, setFlipped] = useState(false);
  const [answered, setAnswered] = useState(false);
  const [correct, setCorrect] = useState(0);
  const [attempted, setAttempted] = useState(0);
  const [lives, setLives] = useState(3);
  const [timer, setTimer] = useState(TIMER_SECONDS);
  const [mcOptions, setMcOptions] = useState([]);
  const [mcSelected, setMcSelected] = useState(null);
  const [xp, setXp] = useState(saved ? saved.xp || 0 : 0);
  const [streak, setStreak] = useState(saved ? saved.streak || 0 : 0);
  const [lastStudy, setLastStudy] = useState(saved ? saved.lastStudy || "" : "");
  const [readSections, setReadSections] = useState(saved ? saved.readSections || {} : {});
  const [bestScores, setBestScores] = useState(saved ? saved.bestScores || {} : {});
  const [showPorts, setShowPorts] = useState(false);
  const [popup, setPopup] = useState(null);
  const [shaking, setShaking] = useState(false);
  const [animKey, setAnimKey] = useState(0);
  const [quizXpEarned, setQuizXpEarned] = useState(0);
  const [isPB, setIsPB] = useState(false);

  const contentRef = useRef(null);
  const popupTimer = useRef(null);

  // Persist state
  useEffect(() => {
    saveState({ xp, streak, lastStudy, readSections, bestScores });
  }, [xp, streak, lastStudy, readSections, bestScores]);

  // Streak check
  useEffect(() => {
    const today = todayStr();
    if (lastStudy === today) return;
    const yesterday = new Date();
    yesterday.setDate(yesterday.getDate() - 1);
    const yStr = yesterday.toISOString().slice(0, 10);
    if (lastStudy === yStr) {
      setStreak(s => s + 1);
    } else if (lastStudy !== "") {
      setStreak(1);
    } else {
      setStreak(1);
    }
    setLastStudy(today);
  }, []);

  // Timer effect for timed mode
  useEffect(() => {
    if (mode !== "timed" || answered || view !== "quiz") return;
    if (timer <= 0) {
      handleTimedAnswer(null);
      return;
    }
    const interval = setInterval(() => {
      setTimer(t => t - 0.1);
    }, 100);
    return () => clearInterval(interval);
  }, [mode, currentCard, answered, timer, view]);

  const chapter = CHAPTERS[chapterIdx];
  const flashcards = chapter ? chapter.flashcards : [];
  const mult = getStreakMultiplier(streak);

  function showXpPopup(amount) {
    if (popupTimer.current) clearTimeout(popupTimer.current);
    setPopup({ amount, id: Date.now() });
    popupTimer.current = setTimeout(() => setPopup(null), 1000);
  }

  function addXp(amount) {
    const adjusted = Math.round(amount * mult);
    setXp(x => Math.max(0, x + adjusted));
    setQuizXpEarned(q => q + adjusted);
    showXpPopup(adjusted);
  }

  function goHome() {
    setView("home");
    setMode(null);
    setAnimKey(k => k + 1);
  }

  function openChapter(idx) {
    setChapterIdx(idx);
    setSectionIdx(0);
    setView("chapter");
    setAnimKey(k => k + 1);

    // Mark first section as read and give XP
    const key = idx + "-0";
    if (!readSections[key]) {
      setReadSections(r => ({ ...r, [key]: true }));
      addXp(XP_READ);
    }
  }

  function changeSection(idx) {
    setSectionIdx(idx);
    setAnimKey(k => k + 1);
    if (contentRef.current) contentRef.current.scrollTop = 0;

    const key = chapterIdx + "-" + idx;
    if (!readSections[key]) {
      setReadSections(r => ({ ...r, [key]: true }));
      addXp(XP_READ);
    }
  }

  function startQuiz() {
    setMode("quiz");
    setView("quiz");
    setCurrentCard(0);
    setFlipped(false);
    setAnswered(false);
    setCorrect(0);
    setAttempted(0);
    setLives(3);
    setQuizXpEarned(0);
    setAnimKey(k => k + 1);
  }

  function startTimed() {
    setMode("timed");
    setView("quiz");
    setCurrentCard(0);
    setFlipped(false);
    setAnswered(false);
    setCorrect(0);
    setAttempted(0);
    setLives(3);
    setTimer(TIMER_SECONDS);
    setQuizXpEarned(0);
    setMcSelected(null);
    setMcOptions(generateMCOptions(flashcards[0].a, flashcards, 0));
    setAnimKey(k => k + 1);
  }

  function handleQuizGrade(isCorrect) {
    if (answered) return;
    setAnswered(true);
    setAttempted(a => a + 1);

    if (isCorrect) {
      setCorrect(c => c + 1);
      addXp(XP_RIGHT);
    } else {
      addXp(XP_WRONG);
      setShaking(true);
      setTimeout(() => setShaking(false), 400);

      if (lives <= 1) {
        // Dead
        setLives(0);
        setTimeout(() => finishQuiz(correct, attempted + 1), 600);
        return;
      }
      setLives(l => l - 1);
    }
  }

  function handleTimedAnswer(selected) {
    if (answered) return;
    setAnswered(true);
    setMcSelected(selected);
    setAttempted(a => a + 1);

    const isCorrect = selected === flashcards[currentCard].a;

    if (isCorrect) {
      setCorrect(c => c + 1);
      const speedBonus = Math.round((timer / TIMER_SECONDS) * 15);
      const totalXp = XP_RIGHT + speedBonus;
      addXp(totalXp);
    } else {
      addXp(XP_WRONG);
      setShaking(true);
      setTimeout(() => setShaking(false), 400);

      if (lives <= 1) {
        setLives(0);
        setTimeout(() => finishQuiz(correct, attempted + 1), 1000);
        return;
      }
      setLives(l => l - 1);
    }
  }

  function advanceCard() {
    const nextIdx = currentCard + 1;
    if (nextIdx >= flashcards.length) {
      finishQuiz(correct, attempted);
      return;
    }
    setFlipped(false);
    setAnswered(false);
    setCurrentCard(nextIdx);
    setMcSelected(null);
    setAnimKey(k => k + 1);

    if (mode === "timed") {
      setTimer(TIMER_SECONDS);
      setMcOptions(generateMCOptions(flashcards[nextIdx].a, flashcards, nextIdx));
    }
  }

  function finishQuiz(finalCorrect, finalAttempted) {
    const pct = finalAttempted > 0 ? Math.round((finalCorrect / finalAttempted) * 100) : 0;

    // Chapter bonus if >= 80%
    if (pct >= 80) {
      addXp(XP_CHAPTER_BONUS);
    }

    // Check personal best
    const modeKey = mode === "timed" ? "timed" : "quiz";
    const bestKey = chapterIdx + "-" + modeKey;
    const prevBest = bestScores[bestKey] || 0;
    const newPB = pct > prevBest;
    if (newPB) {
      setBestScores(b => ({ ...b, [bestKey]: pct }));
    }
    setIsPB(newPB);
    setView("results");
    setAnimKey(k => k + 1);
  }

  /* ---- RENDER ---- */

  // Inject CSS
  useEffect(() => {
    const existing = document.getElementById("app-styles");
    if (existing) existing.remove();
    const style = document.createElement("style");
    style.id = "app-styles";
    style.textContent = CSS;
    document.head.appendChild(style);
  }, []);

  // Top bar
  function renderTopBar(title, showBack = true) {
    return React.createElement("div", { className: "top-bar" },
      React.createElement("div", { className: "top-bar-inner" },
        showBack && React.createElement("button", {
          className: "back-btn",
          onClick: view === "quiz" || view === "results" ? goHome : goHome
        }, "<"),
        React.createElement("span", { className: "top-title" }, title),
        React.createElement("span", { className: "xp-numbers", style: { color: "var(--gold)" } },
          xp + " XP"
        )
      )
    );
  }

  // HOME VIEW
  if (view === "home") {
    const levelInfo = getLevel(xp);
    return React.createElement("div", { className: "app" },
      React.createElement("div", { className: "home-header fade-in", key: "hdr-" + animKey },
        React.createElement("div", { className: "home-title" }, "Security+ SY0-701"),
        React.createElement("div", { className: "home-sub" }, "CompTIA Certification Exam Prep")
      ),
      React.createElement(XPBar, { xp }),
      React.createElement("div", { className: "streak-row" },
        React.createElement("span", null, "Study streak: "),
        React.createElement("span", { className: "streak-count" }, streak + " day" + (streak !== 1 ? "s" : "")),
        mult > 1 && React.createElement("span", { className: "streak-mult" }, mult + "x XP")
      ),
      React.createElement("button", {
        className: "port-btn",
        onClick: () => setShowPorts(true)
      }, "Port Reference"),
      React.createElement("div", { className: "section-title-bar" }, "Chapters"),
      React.createElement("div", { className: "chapter-grid" },
        CHAPTERS.map((ch, i) => {
          const totalSections = ch.sections.length;
          const readCount = ch.sections.filter((_, si) => readSections[i + "-" + si]).length;
          const progress = (readCount / totalSections) * 100;
          const quizBest = bestScores[i + "-quiz"] || 0;
          const timedBest = bestScores[i + "-timed"] || 0;

          return React.createElement("div", {
            key: i,
            className: "chapter-card fade-in",
            style: { animationDelay: (i * 60) + "ms", "--card-color": ch.color },
            onClick: () => openChapter(i)
          },
            React.createElement("div", {
              style: {
                position: "absolute", left: 0, top: 0, bottom: 0, width: 4,
                background: ch.color, borderRadius: "12px 0 0 12px"
              }
            }),
            React.createElement("div", { className: "chapter-top" },
              React.createElement("span", { className: "chapter-num", style: { color: ch.color } },
                "Chapter " + (i + 1)
              ),
              React.createElement("span", { className: "chapter-weight" }, ch.weight)
            ),
            React.createElement("div", { className: "chapter-title" }, ch.title),
            React.createElement("div", { className: "chapter-meta" },
              React.createElement("span", null, totalSections + " sections"),
              React.createElement("span", null, ch.flashcards.length + " cards"),
              quizBest > 0 && React.createElement("span", { className: "chapter-score" },
                "Quiz: " + quizBest + "%"
              ),
              timedBest > 0 && React.createElement("span", { className: "chapter-score" },
                "Timed: " + timedBest + "%"
              )
            ),
            React.createElement("div", { className: "chapter-progress-track" },
              React.createElement("div", {
                className: "chapter-progress-fill",
                style: { width: progress + "%", background: ch.color }
              })
            )
          );
        })
      ),
      showPorts && React.createElement(PortOverlay, { onClose: () => setShowPorts(false) }),
      React.createElement(XPPopup, { popup })
    );
  }

  // CHAPTER VIEW
  if (view === "chapter") {
    const section = chapter.sections[sectionIdx];
    return React.createElement("div", { className: "app" },
      renderTopBar(chapter.title),
      React.createElement("div", { className: "section-nav" },
        chapter.sections.map((s, i) => {
          const isRead = readSections[chapterIdx + "-" + i];
          return React.createElement("button", {
            key: i,
            className: "section-dot" + (i === sectionIdx ? " active" : "") + (isRead ? " read" : ""),
            onClick: () => changeSection(i)
          }, i + 1);
        })
      ),
      React.createElement("div", {
        className: "content-area fade-in",
        key: "content-" + animKey,
        ref: contentRef
      },
        React.createElement("div", { className: "content-title" }, section.title),
        React.createElement(ContentRenderer, { text: section.content })
      ),
      React.createElement("div", { className: "btn-row" },
        React.createElement("button", { className: "btn btn-primary", onClick: startQuiz }, "Start Quiz"),
        React.createElement("button", { className: "btn btn-outline", onClick: startTimed }, "Timed Challenge")
      ),
      React.createElement(XPPopup, { popup })
    );
  }

  // QUIZ VIEW
  if (view === "quiz") {
    const card = flashcards[currentCard];
    const timerPct = (timer / TIMER_SECONDS) * 100;
    const timerColor = timer > 10 ? "var(--success)" : timer > 5 ? "var(--warning)" : "var(--danger)";

    return React.createElement("div", { className: "app" + (shaking ? " shake" : "") },
      renderTopBar(mode === "timed" ? "Timed Challenge" : "Quiz Mode"),
      React.createElement("div", { className: "quiz-header" },
        React.createElement("span", { className: "quiz-progress" },
          (currentCard + 1) + " / " + flashcards.length
        ),
        React.createElement("div", { className: "lives-display" },
          [0, 1, 2].map(i =>
            React.createElement("div", {
              key: i,
              className: "life-dot " + (i < lives ? "filled" : "empty")
            })
          )
        )
      ),

      mode === "timed" && React.createElement("div", { className: "timer-wrap" },
        React.createElement("div", { className: "timer-track" },
          React.createElement("div", {
            className: "timer-fill",
            style: { width: Math.max(0, timerPct) + "%", backgroundColor: timerColor }
          })
        ),
        React.createElement("div", { className: "timer-text" },
          Math.max(0, Math.ceil(timer)) + "s"
        )
      ),

      // Flashcard mode
      mode === "quiz" && React.createElement("div", {
        className: "fade-in",
        key: "card-" + animKey
      },
        React.createElement("div", {
          className: "flashcard-container",
          onClick: () => !flipped && setFlipped(true)
        },
          React.createElement("div", { className: "flashcard" + (flipped ? " flipped" : "") },
            React.createElement("div", { className: "flashcard-label" },
              flipped ? "Answer" : "Question"
            ),
            React.createElement("div", { className: "flashcard-text" },
              flipped ? card.a : card.q
            ),
            !flipped && React.createElement("div", { className: "flashcard-hint" }, "Tap to reveal answer")
          )
        ),
        flipped && !answered && React.createElement("div", { className: "btn-row" },
          React.createElement("button", {
            className: "btn btn-success",
            onClick: () => handleQuizGrade(true)
          }, "Correct"),
          React.createElement("button", {
            className: "btn btn-danger",
            onClick: () => handleQuizGrade(false)
          }, "Wrong")
        ),
        answered && React.createElement("div", { className: "btn-row" },
          React.createElement("button", {
            className: "btn btn-primary",
            style: { flex: 1 },
            onClick: advanceCard
          }, currentCard + 1 >= flashcards.length ? "See Results" : "Next Card")
        )
      ),

      // Timed mode
      mode === "timed" && React.createElement("div", {
        className: "fade-in",
        key: "timed-" + animKey
      },
        React.createElement("div", {
          className: "flashcard",
          style: { cursor: "default", marginBottom: 16 }
        },
          React.createElement("div", { className: "flashcard-label" }, "Question"),
          React.createElement("div", { className: "flashcard-text" }, card.q)
        ),
        React.createElement("div", { className: "mc-options" },
          mcOptions.map((opt, i) => {
            let cls = "mc-btn";
            if (answered) {
              if (opt === card.a) cls += " correct";
              else if (opt === mcSelected) cls += " wrong";
              else cls += " reveal";
            }
            return React.createElement("button", {
              key: i,
              className: cls,
              disabled: answered,
              onClick: () => handleTimedAnswer(opt)
            }, opt);
          })
        ),
        answered && React.createElement("div", null,
          mcSelected === card.a && timer > 0 && React.createElement("div", { className: "speed-bonus" },
            "Speed bonus: +" + Math.round((timer / TIMER_SECONDS) * 15) + " XP"
          ),
          React.createElement("div", { className: "btn-row", style: { marginTop: 12 } },
            React.createElement("button", {
              className: "btn btn-primary",
              style: { flex: 1 },
              onClick: advanceCard
            }, currentCard + 1 >= flashcards.length ? "See Results" : "Next Question")
          )
        )
      ),
      React.createElement(XPPopup, { popup })
    );
  }

  // RESULTS VIEW
  if (view === "results") {
    const finalAttempted = attempted;
    const pct = finalAttempted > 0 ? Math.round((correct / finalAttempted) * 100) : 0;
    const scoreColor = pct >= 80 ? "var(--success)" : pct >= 50 ? "var(--warning)" : "var(--danger)";

    return React.createElement("div", { className: "app" },
      renderTopBar("Results"),
      React.createElement("div", { className: "results-card fade-in", key: "res-" + animKey },
        React.createElement("div", {
          style: { fontSize: 14, fontWeight: 600, color: "var(--body)", marginBottom: 4 }
        }, chapter.title),
        React.createElement("div", {
          style: { fontSize: 12, color: "var(--body)", opacity: 0.7 }
        }, mode === "timed" ? "Timed Challenge" : "Quiz Mode"),
        React.createElement("div", { className: "results-score", style: { color: scoreColor } },
          pct + "%"
        ),
        React.createElement("div", { className: "results-label" },
          correct + " correct out of " + finalAttempted + " attempted"
        ),
        isPB && React.createElement("div", { className: "pb-badge" }, "NEW PERSONAL BEST"),
        React.createElement("div", { className: "results-stats" },
          React.createElement("div", { className: "results-stat" },
            React.createElement("div", { className: "results-stat-val", style: { color: "var(--gold)" } },
              (quizXpEarned >= 0 ? "+" : "") + quizXpEarned
            ),
            React.createElement("div", { className: "results-stat-label" }, "XP Earned")
          ),
          React.createElement("div", { className: "results-stat" },
            React.createElement("div", { className: "results-stat-val" }, lives + "/3"),
            React.createElement("div", { className: "results-stat-label" }, "Lives Left")
          ),
          React.createElement("div", { className: "results-stat" },
            React.createElement("div", { className: "results-stat-val" }, streak),
            React.createElement("div", { className: "results-stat-label" }, "Day Streak")
          )
        ),
        React.createElement("div", { className: "btn-row" },
          React.createElement("button", {
            className: "btn btn-primary",
            onClick: () => {
              setView("chapter");
              setMode(null);
              setAnimKey(k => k + 1);
            }
          }, "Retry"),
          React.createElement("button", { className: "btn btn-outline", onClick: goHome }, "Home")
        )
      ),
      React.createElement(XPPopup, { popup })
    );
  }

  return null;
}

/* ----------------------------------------------------------
   MOUNT
   ---------------------------------------------------------- */
const root = ReactDOM.createRoot(document.getElementById("root"));
root.render(React.createElement(App));
