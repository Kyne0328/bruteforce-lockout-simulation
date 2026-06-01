**Group Members:** 

1\. Alexander L. Arche 

2\. Kyne Anthony F. Pizon 

3\. Gerald Andrei P. Villa 

**Cybersecurity Discrete Event Simulation Proposals Proposal 1: Brute Force Login Attack Simulation** 

**A. Project Title and Description** 

Project Title: Discrete Event Simulation of Brute Force Login Attacks and Account Lockout Policy 

This proposal focuses on simulating a login system that receives repeated password attempts from an attacker. The simulation represents a common cybersecurity situation where an attacker tries many password combinations to gain unauthorized access. It also includes an account lockout policy, such as locking an account after 3 or 5 failed attempts, to observe how this defense affects the system. 

In the real world, brute force login attacks are common against websites, school portals, banking systems, and company accounts. A discrete event simulation can show what happens over time as login attempts arrive, the system checks passwords, failures are recorded, and security responses are triggered. 

**B. Problem Definition** 

A login system without a proper lockout policy may allow too many repeated password attempts. This increases the chance of unauthorized access and may also use unnecessary system resources. However, a lockout policy that is too strict may accidentally block legitimate users who simply mistype their passwords. 

The simulation aims to analyze how different account lockout rules affect security and usability. It will support decisions such as whether accounts should be locked after 3 failed attempts or 5 failed attempts, and how quickly an admin alert should be generated. 

**C. Objectives of the Simulation** 

● Compare system behavior with and without an account lockout policy. 

● Measure the number of failed login attempts before accounts are locked. 

● Analyze how quickly the system can detect suspicious login activity. 

● Estimate the number of admin alerts generated under different attack intensities. 

● Balance account protection with the risk of locking legitimate users. 

**D. Identified Entities, Events, and Resources** 

| Entities  | Events  | Resources |
| :---- | :---- | :---- |
| Attacker  | Attacker attempts login  | Login server |
| Legitimate user  | System checks password  | Authentication database |
| User account  | Failed attempt is recorded  | Failed-attempt counter |
| Login request  | Account gets locked after 3 or 5 failed attempts | Account lockout mechanism |
| Admin notification  | Admin is alerted  | Admin monitoring console |

**E. Initial Assumptions** 

● The attacker sends login attempts at a fixed or randomly generated rate. 

● Each failed login attempt increases the failed-attempt counter by one. 

● The account lockout threshold will be tested at 3 failed attempts and 5 failed attempts. ● A successful password guess is considered unlikely during a short simulation run. 

● An admin alert is generated immediately after an account is locked. 

● The system can process one login check at a time or process several in parallel, depending on the scenario.

