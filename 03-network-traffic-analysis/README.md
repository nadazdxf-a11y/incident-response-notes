# Network Traffic Analysis for Intrusion Detection

### Part 3: Layers, ARP Attacks, and IP-Layer Detection

*Study notes based on the INE IHRP / eCIR learning path. Continues [Part 2: Containment, Eradication, Recovery](../02-containment-eradication-recovery/).*

> **Educational purpose only.** Capture and analyze traffic only on networks you own or are explicitly authorized to monitor.

## Table of Contents

- [Introduction](#introduction)
- [1. Intrusion Detection by Analyzing Traffic](#1-intrusion-detection-by-analyzing-traffic)
- [2. Network Access Layer](#2-network-access-layer)
- [3. IP-to-MAC Association: ARP](#3-ip-to-mac-association-arp)
- [4. ARP Spoofing and ARP Poisoning](#4-arp-spoofing-and-arp-poisoning)
- [5. MAC Flooding and the CAM Table](#5-mac-flooding-and-the-cam-table)
- [6. IP Layer: Analyzing and Detecting Attacks](#6-ip-layer-analyzing-and-detecting-attacks)
- [7. Wireless: 802.11 Beacon Frames](#7-wireless-80211-beacon-frames)
- [8. Putting It Together: Example Investigation](#8-putting-it-together-example-investigation)
- [Conclusion](#conclusion)

---

## Introduction

[Part 1](../01-detection-and-containment/) introduced detection at the network, host, and application levels, and [Part 2](../02-containment-eradication-recovery/) covered what happens after an incident is confirmed. This part goes deeper into the **network level**: how an analyst detects intrusions by **analyzing traffic**, and which attacks show up at the lower layers (network access and IP).

The central idea: every attack has to travel over the network as protocol messages, and every protocol has rules. If you know what a normal frame, packet, or segment looks like, abnormal ones stand out.

| Layer of attack | What the analyst inspects | Example attacks |
|---|---|---|
| Application | HTTP, DNS, SMTP content | SQL injection, DNS tunneling, phishing |
| Transport | TCP/UDP flags, ports, sessions | Port scans, SYN floods |
| Internet (IP) | IP header fields, fragments, TTL | IP spoofing, fragmentation evasion, tunneling |
| Network access | Frames, MAC and ARP | ARP spoofing, MAC flooding, rogue access points |

---

## 1. Intrusion Detection by Analyzing Traffic

Traffic analysis means capturing packets (or flow metadata) and comparing what you see against the expected behavior of each protocol and each layer. It supports several detection methods from Part 1:

- **Protocol analysis:** does the traffic follow the protocol specification?
- **Signature matching:** does it match a known attack pattern?
- **Anomaly detection:** does it deviate from the baseline?

### 1.1 Protocols are described in RFCs

An **RFC (Request for Comments)** is a document, published by the IETF, that defines how an internet protocol should behave. When a packet does not match the RFC, that is a lead worth following.

| Protocol | RFC |
|---|---|
| IP (IPv4) | RFC 791 |
| ICMP | RFC 792 |
| ARP | RFC 826 |
| TCP | RFC 9293 (replaces RFC 793) |
| IPv6 | RFC 8200 |
| IPv6 Neighbor Discovery | RFC 4861 |

### 1.2 Layered models and encapsulation

Two models describe how network communication is organized:

| OSI model (7 layers) | TCP/IP model (4 layers) | Data unit (PDU) | Example protocols |
|---|---|---|---|
| Application | **Application** | Data | HTTP, SMTP, DNS |
| Presentation | | Data | |
| Session | | Data | |
| Transport | **Transport** | Segment (TCP) / Datagram (UDP) | TCP, UDP |
| Network | **Internet** | Packet | IPv4, IPv6 |
| Data Link | **Network Access** | Frame | Ethernet, Wi-Fi (IEEE 802) |
| Physical | | Bits | |

**Encapsulation:** as data moves down the stack, each layer wraps it with its own header:

```
Application data
  + TCP/UDP header            → Segment
    + IP header               → Packet
      + Ethernet header/trailer → Frame
        → bits on the wire
```

Wireshark displays this layering directly: in the packet details pane, each layer is a separate expandable section (Frame, Ethernet, IP, TCP, then the application protocol). Reading a packet from the outside in is how an analyst checks each layer for anomalies.

### 1.3 Wireshark essentials

Wireshark is a packet analyzer. Two kinds of filters:

- **Capture filters** limit what is recorded (BPF syntax, for example `host 10.0.0.5`)
- **Display filters** limit what is shown after capture (for example `ip.addr == 10.0.0.5`)

**The Statistics menu** helps spot patterns quickly:

| Statistics tool | What it shows | Useful for |
|---|---|---|
| Protocol Hierarchy | Share of traffic per protocol | Unexpected protocols (for example IPv6 tunnels, unusual ARP volume) |
| Conversations | Pairs of hosts, with bytes and packets | Scanners, beaconing, large transfers |
| Endpoints | Per-host totals | Top talkers, a host with many MACs or IPs |
| I/O Graph | Traffic over time | Bursts, regular beaconing intervals |
| Expert Information | Wireshark's own warnings | Duplicate IPs, retransmissions, malformed packets |

**Display filters used throughout this guide**

| Filter | Purpose |
|---|---|
| `arp` | All ARP traffic |
| `arp.opcode == 1` / `arp.opcode == 2` | ARP requests / replies |
| `arp.isgratuitous` | Gratuitous ARP |
| `arp.duplicate-address-detected` | Two MACs claiming one IP |
| `eth.addr == aa:bb:cc:dd:ee:ff` | Traffic to or from a MAC |
| `ip.flags.mf == 1 \|\| ip.frag_offset > 0` | Fragmented IPv4 packets |
| `ip.ttl < 5` | Packets with a very low TTL |
| `icmp.type == 11` | ICMP Time Exceeded |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | Connection attempts (SYN scans) |
| `ip.proto == 41` | IPv6 encapsulated in IPv4 |
| `wlan.fc.type_subtype == 0x08` | 802.11 beacon frames |

---

## 2. Network Access Layer

The network access layer (OSI Data Link and Physical) moves **frames** between devices on the same local network. It is built on a **family of protocols** defined by the IEEE 802 standards.

| Technology | Standard | Notes |
|---|---|---|
| Ethernet | **IEEE 802.3** | Wired LAN, connects to switches |
| Wi-Fi (wireless LAN) | **IEEE 802.11** | Access points and wireless clients |
| Bluetooth | **IEEE 802.15.1** | Short-range personal networks |

### 2.1 Ethernet frames

An Ethernet frame is **between 64 and 1518 bytes**, made up of a header, the data (payload), and a trailer.

| Field | Size |
|---|---|
| Destination MAC | 6 bytes |
| Source MAC | 6 bytes |
| EtherType (what is inside, for example IPv4 or ARP) | 2 bytes |
| Payload | 46 to 1500 bytes |
| FCS (error check) | 4 bytes |

Frames that are shorter or longer than allowed, or carry bad checksums, can indicate faults, malformed traffic, or injected frames.

### 2.2 NIC and MAC address

Every **network interface card (NIC)** has a **MAC address**, which identifies it on the local network.

- **48 bits = 6 bytes = 12 hexadecimal characters**, for example `00:1A:2B:3C:4D:5E`
- The **first 3 bytes** are the **OUI (Organizationally Unique Identifier)**, assigned by the IEEE to the vendor (for example Cisco)
- The **last 3 bytes** are assigned by the vendor to the individual NIC

Analyst uses of the OUI:

- Identify the vendor of an unknown device
- Spot a mismatch (a "printer" whose MAC belongs to a laptop vendor)
- Notice devices that use locally administered or randomized addresses

### 2.3 MAC address spoofing

MAC spoofing means changing a device's MAC address to impersonate another device, for example to bypass MAC filtering or to take over another host's identity on the LAN.

**Detection**

- The same MAC appearing on two different switch ports (a "MAC flap" in the switch logs)
- A MAC whose OUI does not match the expected device type
- Unexpected changes in DHCP lease information for a known MAC

---

## 3. IP-to-MAC Association: ARP

Hosts communicate by IP address at the network layer, but frames are delivered by MAC address at the network access layer. Something has to **associate an IP address with a MAC address**:

| IP version | Protocol |
|---|---|
| IPv4 | **ARP** (Address Resolution Protocol) |
| IPv6 | **Neighbor Discovery** (Neighbor Solicitation / Neighbor Advertisement, carried in ICMPv6) |

### 3.1 How ARP works

ARP is used when a host knows the destination **IP** but needs its **MAC**.

1. **ARP request (broadcast):** the sender asks everyone on the LAN. The frame's destination MAC is the broadcast address `FF:FF:FF:FF:FF:FF`, and it carries the sender's IP and MAC and the target IP:
   *"Who has 192.168.1.1? Tell 192.168.1.50."*
2. **ARP reply (unicast):** the owner answers with its MAC:
   *"192.168.1.1 is at aa:bb:cc:dd:ee:ff."*
3. The sender stores the answer in its **ARP cache** and uses it for later frames.

```bash
arp -a              # Windows or Linux: show the ARP cache
ip neigh show       # Linux
```

### 3.2 Why ARP is vulnerable

The weaknesses come from ARP's original design:

- **No validation:** ARP has no authentication, so a host accepts a reply without checking who sent it ("no validation")
- **Stateless:** there is no handshake. A host can accept a reply even if it never sent a request, and any host can send a **gratuitous ARP reply** (an unsolicited announcement)
- Anyone on the LAN can claim any IP address

These properties make ARP the base for the best-known LAN attacks: **ARP spoofing / poisoning** and the **Man-in-the-Middle (MITM)** attack. The same weakness exists in IPv6 Neighbor Discovery unless secured.

---

## 4. ARP Spoofing and ARP Poisoning

**ARP poisoning** is an attack used to **intercept traffic on a switched network**. Because a switch sends frames only to the port that owns the destination MAC, a third host normally cannot see traffic between two others. Poisoning changes that.

### 4.1 How the attack works

Assume PC1 (victim), PC2 (gateway or another host), and PC3 (attacker) on the same switch.

1. The attacker sends **gratuitous ARP replies** to PC1 saying "PC2's IP is at **my MAC**," and to PC2 saying "PC1's IP is at **my MAC**"
2. Both hosts update their **ARP caches** with the false mapping
3. PC1 and PC2 now send their frames to the attacker's MAC
4. The attacker sits **between** them and can read, record, or change the traffic. This is a **Man-in-the-Middle attack**
5. The attacker enables **IP forwarding** so traffic still reaches its real destination, which keeps the victims from noticing a problem. Without forwarding, the attack becomes a denial of service

**Spoofing vs poisoning**

- **ARP spoofing:** forging ARP messages to impersonate another host's IP
- **ARP poisoning:** the result, where victims' ARP caches contain false entries

The two terms are often used interchangeably.

### 4.2 What the attacker can do

- Capture credentials and sessions sent in clear text (HTTP, FTP, Telnet)
- Redirect or modify traffic
- Combine with other attacks, such as DNS spoofing or SSL stripping
- Cause a denial of service if forwarding is off

### 4.3 Detection

**In the ARP cache**

```cmd
arp -a
```

Warning sign: two different IP addresses (for example the gateway and another host) mapped to the **same MAC**, or the gateway's MAC changing without a reason.

**In Wireshark**

- A burst of ARP replies with no matching requests (`arp.opcode == 2`)
- `arp.isgratuitous` frames sent repeatedly
- **Expert Information** warning about a duplicate IP address (`arp.duplicate-address-detected`)
- One MAC address answering for several IPs
- An abnormal volume of ARP in Statistics > Protocol Hierarchy

**With tools**

- **arpwatch:** keeps a database of IP-MAC pairs and alerts on changes
- IDS rules and switch features that watch ARP behavior

### 4.4 Prevention and containment

| Control | How it helps |
|---|---|
| **Static ARP entries** | Fixed IP-MAC entries for critical hosts such as the gateway. Effective but hard to scale |
| **Dynamic ARP Inspection (DAI)** | The switch checks ARP packets against the DHCP snooping table and drops invalid ones |
| **DHCP snooping** | Builds the trusted IP-MAC-port table that DAI relies on |
| **Port security** | Limits which MACs can use a port |
| **Network segmentation / VLANs** | Smaller broadcast domains give attackers fewer targets |
| **Encryption (TLS, SSH, VPN)** | Even if traffic is intercepted, it is unreadable |
| **Monitoring** | arpwatch and IDS alerts |

**Containment steps for an ARP spoofing incident**

1. Identify the attacker's MAC from the captured ARP replies
2. Find the switch port that MAC is on (`show mac address-table address <mac>`) and shut it down or isolate it
3. Clear the ARP caches on the victims (`arp -d *` on Windows, `ip neigh flush all` on Linux)
4. Restore correct entries and enable DAI and port security
5. Save the packet capture as evidence and hash it
6. Treat anything sent in clear text during the attack as compromised, and reset affected credentials

---

## 5. MAC Flooding and the CAM Table

A switch learns which MAC address lives on which port and stores the pairs in its **CAM (Content Addressable Memory) table**. The table is **limited in size inside the switch**.

### 5.1 The attack

In a **MAC flooding** attack, the attacker sends a huge number of frames with **random source MAC addresses**. The CAM table fills up. When the switch cannot learn new addresses, many switches start to **flood unknown unicast traffic out of every port**, so the switch behaves like a **hub**. The attacker can then capture traffic meant for other hosts.

### 5.2 Detection

- A very large number of different source MACs coming from **one port**
- Sudden growth of the CAM table (`show mac address-table count`)
- Switch log messages about port security violations or MAC flapping
- In Wireshark: many frames with random, non-vendor-consistent source MACs

### 5.3 Prevention: port security

**Port security** limits how many MAC addresses a port may learn and what to do on a violation.

```
interface FastEthernet0/1
 switchport mode access
 switchport port-security
 switchport port-security maximum 2
 switchport port-security mac-address sticky
 switchport port-security violation shutdown
```

| Violation mode | Behavior |
|---|---|
| `protect` | Drops frames from extra MACs, no log |
| `restrict` | Drops frames and logs the violation |
| `shutdown` | Puts the port in an error-disabled state |

---

## 6. IP Layer: Analyzing and Detecting Attacks

At the IP layer the analyst focuses on the **source IP and destination IP** and on the **IP header**. IP is best-effort: it does not guarantee delivery. Packets can be **lost, expired, or dropped**, and **reliability is handled by the transport layer (TCP)**, which detects missing data and retransmits it.

### 6.1 IP versions

| | IPv4 | IPv6 |
|---|---|---|
| Address size | 32 bits | 128 bits |
| Address resolution | ARP | Neighbor Discovery |
| Header | Variable (20 to 60 bytes) | Fixed 40 bytes |
| Lifetime field | TTL | Hop Limit |
| Fragmentation | By routers or source | By the source only |

### 6.2 Important IP header fields (IPv4)

| Field | Meaning | Why it matters for detection |
|---|---|---|
| **Version** | 4 or 6 | Tells which format to decode |
| **Header length (IHL)** | Length of the header | Unusual values can hint at options or malformed packets |
| **Total length** | Header + data | Must match the real size; mismatches indicate crafted or truncated packets |
| **Identification** | Same value for all fragments of a packet | Used to group fragments |
| **Flags (DF, MF)** | Don't Fragment, More Fragments | Fragmentation behavior |
| **Fragment offset** | Position of the fragment within the original packet | Used to reassemble; the first fragment has offset 0 |
| **TTL (Time To Live)** | Decreases by 1 at every router; the packet is dropped at 0 | Expired packets, traceroute, evasion |
| **Protocol** | What is inside (6 TCP, 17 UDP, 1 ICMP, 41 IPv6) | Spot unexpected encapsulation |
| **Source IP / Destination IP** | Sender and receiver | Spoofed, internal-looking, or unusual addresses |

### 6.3 TTL and expired packets

Each router decreases the TTL by 1. At 0 the packet is dropped, and the router sends an **ICMP Time Exceeded** message (type 11) back. TTL helps with:

- Loop prevention
- Traceroute, which uses increasing TTLs to map the path
- **Forensics:** TTL values hint at the sender's OS (for example default values near 64, 128, or 255) and the number of hops

### 6.4 Fragmentation

When a packet is larger than the **MTU** of a link, it is split into **fragments**. Each fragment carries the same **Identification**, the **MF** flag (except the last), and a **fragment offset**. The receiving host reassembles them.

**Why attackers use it (evasion)**

An IDS/IPS has to reassemble fragments exactly the way the destination host does. If it does not, an attacker can hide a malicious payload:

- **Tiny fragments:** the attack signature is split across fragments so no single fragment matches
- **Overlapping fragments:** different overlap rules between the IDS and the host produce different reassembled data
- **Out-of-order fragments** to confuse simple inspection
- **TTL manipulation:** some packets are sent with a TTL that lets them reach the IDS but expire before the target, so the IDS sees data the host never receives (an *insertion* attack)

Older attacks such as **Teardrop** (bad overlapping offsets) and **Ping of Death** (oversized reassembled packets) also abuse fragmentation.

**Detection and defense**

- Wireshark: `ip.flags.mf == 1 || ip.frag_offset > 0`
- `tcpdump`: `tcpdump -nn 'ip[6:2] & 0x3fff != 0'`
- Alert on fragments that are tiny, overlapping, or unusual in volume, since legitimate traffic rarely fragments
- Use an IDS/IPS that **reassembles fragments** (for example Snort's frag3 or Suricata's defrag engine) before inspection
- Drop abnormal fragments at the firewall and normalize traffic

### 6.5 Nmap and scans

**Nmap** is a network scanner used for discovery, port scanning, and, with its scripting engine, **vulnerability scans**. Administrators use it, and so do attackers during reconnaissance, so recognizing it matters.

**What an Nmap scan looks like in traffic**

| Scan | Pattern |
|---|---|
| **SYN scan** | Many SYN packets to many ports from one source, answered with RST, and the handshake is never completed |
| **Host discovery** | ICMP echo, ARP, or SYN/ACK probes across a subnet |
| **Vulnerability scripts (NSE)** | HTTP requests and probes with distinctive strings (for example a User-Agent mentioning the Nmap Scripting Engine) |
| **Evasion options** | Fragmented packets (`-f`), changed TTLs, decoy source addresses, and slow timing |

**Detection**

- Wireshark: `tcp.flags.syn == 1 && tcp.flags.ack == 0`, and look at Statistics > Conversations for one source touching many ports
- Many RST or ICMP port-unreachable replies
- IDS rule example:

```
alert tcp any any -> $HOME_NET any (msg:"Possible SYN scan"; flags:S; detection_filter:track by_src, count 20, seconds 3; sid:1000001; rev:1;)
```

### 6.6 IPv6 tunneling

**IPv6 tunneling** carries IPv6 packets **inside IPv4 packets**, so IPv6 can cross IPv4-only networks. Common mechanisms include 6in4 (IP protocol 41), 6to4, ISATAP, and Teredo (UDP port 3544).

**Why it matters for security**

- Tunneled traffic can **bypass IPv4-only firewalls and IDS** that do not decode the inner packet
- Attackers can use it for covert command-and-control or data exfiltration
- Many hosts have IPv6 and tunneling features enabled without the administrator knowing

**Detection**

- Wireshark: `ip.proto == 41`, `udp.port == 3544`, or an `ipv6` layer nested inside `ip`
- Statistics > Protocol Hierarchy showing IPv6 where none is expected
- Review which hosts have tunneling interfaces active

**Defense**

- Disable tunneling features that are not needed
- Block protocol 41 and Teredo at the perimeter if not used
- Make sure the firewall and IDS **inspect inside tunnels**, and apply the same rules to IPv6 as to IPv4

---

## 7. Wireless: 802.11 Beacon Frames

In Wi-Fi (IEEE 802.11), an access point (AP) announces itself with periodic **beacon frames**, which are management frames.

**A beacon contains**

- The **SSID** (network name) and **BSSID** (the AP's MAC)
- Channel and supported data rates
- Security settings (for example WPA2/WPA3 information)
- The beacon interval (typically about 100 ms)

**Capturing them:** the wireless adapter must support **monitor mode** so it can capture 802.11 frames that are not addressed to it.

```
Wireshark display filter:   wlan.fc.type_subtype == 0x08     (beacon frames)
                            wlan.fc.type_subtype == 0x0c     (deauthentication frames)
```

**What analysts look for**

| Observation | Possible attack |
|---|---|
| Same SSID from a different BSSID, vendor OUI, channel, or with weaker security | **Evil twin / rogue AP** |
| Dozens or hundreds of fake SSIDs appearing at once | **Beacon flood** |
| Large numbers of deauthentication frames | **Deauthentication attack** (forces clients to reconnect, often to a rogue AP) |

---

## 8. Putting It Together: Example Investigation

**Scenario:** users report slow browsing and certificate warnings.

1. **Hunch:** MITM suspected on the LAN
2. **Capture:** run Wireshark on a mirrored port. Filter `arp`
3. **Finding:** Statistics > Conversations shows one MAC sending a large number of ARP replies. `arp -a` on a victim shows the gateway IP mapped to that MAC
4. **Confirmation:** `arp.duplicate-address-detected` fires, and the MAC's OUI belongs to a consumer device vendor, not the switch/router vendor
5. **Locate:** the switch CAM table shows the MAC on port Fa0/12
6. **Contain:** shut down the port, flush ARP caches, and enable DAI and port security
7. **Preserve evidence:** save the capture and record its SHA-256 hash
8. **Follow up:** check whether credentials crossed the network in clear text, and reset them if so
9. **Post-incident:** add an arpwatch alert and a SIEM rule for gratuitous-ARP bursts

---

## Conclusion

Network traffic analysis works because protocols have rules, and attacks break them:

- At the **network access layer**, the weaknesses of ARP (no validation, stateless) enable ARP spoofing and MITM, and the limited CAM table enables MAC flooding
- At the **IP layer**, header fields such as total length, fragment offset, and TTL reveal fragmentation tricks, scans, and tunnels
- At every layer, **RFCs** define the expected behavior and **Wireshark** shows the encapsulated layers so you can compare reality with the specification

**Key takeaways**

- Know the layers and data units: data, segment, packet, frame, bits
- IEEE 802.3 is Ethernet, 802.11 is Wi-Fi, and 802.15.1 is Bluetooth
- A MAC address is 48 bits (6 bytes, 12 hex characters); the first 3 bytes identify the vendor (OUI)
- ARP maps IPv4 to MAC; IPv6 uses Neighbor Discovery
- ARP has no validation and is stateless, which allows gratuitous ARP replies and MITM
- Defend with static ARP, DAI, DHCP snooping, port security, and encryption
- MAC flooding fills the CAM table and turns a switch into a hub; port security stops it
- Fragmentation and TTL can be used to evade an IDS/IPS that does not reassemble like the host
- IPv6 tunneling can hide traffic from IPv4-only controls
