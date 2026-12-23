---
title: "Active Directory Lab Study Roadmap"
description: "GC - Global Catalog (a global repository that contains the data of the whole Forest)"
pubDate: 2026-07-26
platform: "Lab Study"
os: "Windows"
difficulty: "Reference"
category: "Active Directory"
order: 7
tags: ["active-directory", "roadmap", "lab-notes"]
---

GC - Global Catalog (a global repository that contains the data of the whole Forest)

FSMO - Flexible single master operation Role

5 - Roles
- schema master
-  DNM (domain Naming master (used for maitinaing the Addtion and deletion of the doamin))
- RID - relative Identifier
- PDC - Primary domain controller - it handles TIme synchronization between DCs
- infra master 


Authentication Protocols

DC >> CDC >> ADC >> RODC(learn first and then use it .)


importance of the Time synchronization(make sure that you have synchronized the time zone)

Installation:
- install the windows server 
- install AD DS
- Configure it's as a DNS 
- promote the machine as the Root DC
- then also create appropriate sites
- CDC (same as above but make sure to watch after the sites)

things about the NTDS and SYSVOL

SYSVOL  - stores GPOs, Logon Scripts and DC replicas
NTDS -  all the Credentials and (i mean it stores all the kind of objects that came under a domain)

words like :
- UPN - User principle Name
- SPN - Service Principle Name 

Join the normal workstation to the domain . first change the mode from the workstation to the Domain ,
then assign IP in the subnet of the domain 
then try to authenticate it with the DC and Boom!

you have joined the DOmain exmaple.local

Include the concept of the recycle bin .(can't disable it ,so enable only when neccessery)
