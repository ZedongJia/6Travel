# 6Travel2 - Find out the last responsive node on the path for the large-scale network diagnosis!

> Are IPv6 Extension Headers Reliable?

## New update!

1. support up to `11` different types (Destination Options header, Routing header, ...) of IPv6 Extension header measurement for ICMPv6, TCP and UDP measurement
2. support UDP for (DNS, SNMPv3)
3. Easy to extend constructions such as EH-in-EH-in..., etc.

## Environment

-   Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz
-   Ubuntu 20.04.2
-   gcc version 9.4.0
-   libpcap
-   pthread

## Using 6Travel

### Build 6Travel
```bash
cmake -B build .
make -C build
```

### Run 6Travel
```bash
sudo ./build/6travel -i eth0 -m 1 -M 40 -p 50000 -o output_file.csv -d 80 -x icmpv6 input_ipv6_addresses.txt
```

## Datasets of 6Travel

| Source  | #Hosts |  #AS   |  #BGP  |
| :-----: | :----: | :----: | :----: |
| Hitlist |  42M   | 14,440 | 46,878 |

### Contact E-mail

6Travel@example.com (Will be updated after the paper is accepted)

### Usage Restrictions

This data is only allowed to be used for academic research. Any form of commercial use, data resale, or other non-academic use is strictly prohibited. Without permission, the data shall not be used to develop commercial products, conduct profit-making analysis, or disseminate it to commercial institutions.

### Acquisition Method

If you need to obtain the data, please send an email to us using your academic institution email. The email subject should indicate: 6Travel Dataset Application for Academic Use - [Applicant's Name] - [Affiliated Institution]. The content of the email should include the following information:

-   Applicant's name, affiliated academic institution, and title/identity (such as graduate student, researcher, etc.).
-   Specific research project name, research purpose, and brief content for which the data is planned to be used.
-   The required data scale, including the quantity, scope and specific types of data needed.
-   A commitment to using the data solely for academic research and not for commercial use or illegal dissemination.

### Review Process

We will review the email within 7 working days after receiving it. After the review is passed, we will send you the data acquisition link and usage authorization instructions via email. If the application is not approved, the specific reason will also be informed.

### Liability Statement

Since these data are sensitive to some of the probed networks, if it is found that the data user violates the agreement of academic use, we have the right to terminate the data usage authorization immediately and reserve the right to pursue legal liability. The data user shall bear all relevant responsibilities arising from the use of the data, and our side shall not be responsible for any problems that may occur during the data usage process.

We are committed to promoting academic cooperation and knowledge progress. Thank you for your understanding and cooperation! If you have any questions, please feel free to contact us.
