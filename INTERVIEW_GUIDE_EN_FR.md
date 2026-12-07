# GridPulse OT — Bilingual Technical & Critical-Infrastructure Interview Guide (EN / FR)

---

## Part 1 — English: Architecture Pitch, IT/OT Convergence & Moroccan Infrastructure Context

### 1. Elevator Pitch (60 Seconds)
> "I built **GridPulse OT**, a zero-dependency Operational Technology security and telemetry anomaly workbench using pure Python 3 standard library and vanilla SVG/JS. Instead of treating Modbus-TCP traffic as generic IT packets, GridPulse OT parses raw MBAP/PDU frames in `struct` bytes, enforces HMI write-allowlists and maintenance-window locks, and cross-checks PLC registers against a physical hydraulic invariant model and rolling Z-score drift detector. This bridges IT cybersecurity visibility with physical process safety—without introducing fragile external dependencies into air-gapped or constrained OT environments."

### 2. Why Zero-Dependency Matters in Real OT Environments
- **Air-gapped & Legacy Constraints**: Industrial substations, desalination skids, and port cranes rarely have internet access or modern package managers. Pure Python standard library (`struct`, `sqlite3`, `http.server`, `statistics`) makes auditing and deployment deterministic and lightweight.
- **Small Attack Surface**: Zero third-party libraries eliminates supply-chain CVEs and transitive dependency bloat on edge telemetry collectors or passive SPAN/TAP probes.

### 3. Why Protocol Inspection Alone Is Not Enough (Physical Invariants)
- **Syntactically Valid, Physically Lethal**: An attacker on a compromised engineering workstation can issue a completely valid Modbus-TCP FC `0x06` (`Write Single Register`) packet that raises a pressure setpoint from `5.10 bar` to `9.45 bar`. Traditional IT firewalls only see port `502/TCP` traffic that conforms to the Modbus spec.
- **Sensor Spoofing / Stuxnet-style Concealment**: If an HMI displays normal flow while a valve is slammed shut at `54 Hz` pump speed, simple threshold alarms miss the contradiction. GridPulse OT compares measured flow $Q$ against physics-expected flow $\hat{Q}(\text{pump Hz}, \text{valve \%}, P)$ and detects the coupling violation immediately.

### 4. Strategic Relevance to Moroccan Industrial, Port, Energy & Water Modernization
Morocco's critical infrastructure transformation creates high demand for **IT/OT convergence engineers** who understand both data pipelines and physical safety:
- **Water Security & Desalination Plants** (e.g., Casablanca, Agadir, Safi, Dakhla desalination & high-pressure RO loops): High-pressure feed pumps and control valves operate under tight pressure/flow envelopes; unauthorized setpoint jumps or sensor drift directly risk membrane damage or water supply interruption.
- **Port Automation & Logistics** (e.g., Tanger Med, Nador West Med): Automated RTG cranes, reefer power telemetry, and terminal energy distribution rely on PLC/SCADA buses where write-burst detection prevents operational disruption.
- **Energy Transition & Smart Grids** (e.g., Noor solar complexes, wind farms, ONEE substations): Distributed SCADA telemetry across substations requires passive protocol parsing and anomaly scoring aligned with national critical-infrastructure resilience guidelines (e.g., **DGSSI** cybersecurity directives and Law `05-20`).
- **Industrial & Mining Processing** (e.g., OCP automated chemical/slurry/pipeline loops): Combining process physics invariants with OT telemetry auditing improves predictive reliability and cyber-physical safety simultaneously.

### 5. Common Technical Interview Questions & Crisp Answers
- **Q: How does Modbus-TCP framing work at the byte level?**
  - *A*: A Modbus-TCP ADU starts with a 7-byte MBAP header (`>HHHB`: 2-byte Transaction ID, 2-byte Protocol ID `0x0000`, 2-byte Remaining Length covering Unit ID + PDU, and 1-byte Unit ID), followed by the PDU (`1-byte Function Code` + data payload). In `ot_analyzer.py`, `MBAP_STRUCT` unpacks and validates exact length alignment before decoding PDU fields.
- **Q: How do you distinguish normal diurnal demand shifts from cyber attacks or sensor drift?**
  - *A*: Normal diurnal swings follow smooth sinusoidal demand where flow $Q$ matches $\hat{Q}$ and pressure tracks setpoint within RoC limits. Cyber tampering trips write-allowlist/maintenance-lock rules or RoC jumps, while gradual spoofing diverges from the physical model and pushes rolling Z-scores (`z_pressure`, `z_flow`) beyond $\pm 3.2\sigma$.
- **Q: How would you deploy this in production without interfering with deterministic PLC scan cycles?**
  - *A*: Deploy passively on a **network TAP or switch SPAN port** inside the Purdue Level 1/2 DMZ boundary, never inline in the real-time PLC control loop.

---

## Part 2 — Français : Argumentaire Technique, Convergence IT/OT & Infrastructures Critiques au Maroc

### 1. Pitch en 60 Secondes
> « J'ai conçu **GridPulse OT**, un banc d'analyse de télémétrie industrielle et de cybersécurité Modbus-TCP sans aucune dépendance externe, développé en Python 3 standard et SVG/JS natif. Au lieu de traiter les flux industriels comme de simples paquets IT, GridPulse OT décode les trames binaires MBAP/PDU avec `struct`, contrôle les politiques d'écriture automate (liste blanche HMI, verrou de maintenance) et croise les registres PLC avec un modèle d'invariant physique hydraulique et une dérive statistique par Z-score glissant. »

### 2. Pourquoi le « Zéro Dépendance » est Décisif en Environnement OT
- **Contraintes de cloisonnement (Air-Gap)** : Les postes de contrôle industriels et stations critiques n'ont pas accès aux dépôts publics (`PyPI`/`npm`). Un outil reposant exclusivement sur la bibliothèque standard Python est auditable, portable et immédiatement déployable sur sonde passive.
- **Surface d'attaque minimale** : L'absence de bibliothèques tierces supprime les vulnérabilités de chaîne d'approvisionnement (*supply-chain CVEs*) sur les nœuds de supervision.

### 3. Pourquoi l'Analyse Protocolaire Seule Ne Suffit Pas
- Une commande Modbus-TCP `FC 0x06` (*Write Single Register*) écrivant une consigne à `9.45 bar` est parfaitement valide syntaxiquement pour un pare-feu IT, mais dangereuse physiquement.
- De même, si un capteur est usurpé, la comparaison entre le débit mesuré $Q$ et le débit théorique $\hat{Q}$ (calculé à partir de la vitesse pompe, de la vanne et de la pression) révèle immédiatement l'incohérence physique.

### 4. Pertinence pour la Modernisation Industrielle, Portuaire, Énergétique et Hydrique au Maroc
- **Dessalement d'Eau et Réseaux Hydriques** (Casablanca, Agadir, Safi, Dakhla) : Protection des boucles haute pression d'osmose inverse contre les sauts de consigne et la dérive de capteurs.
- **Automatisation Portuaire** (Tanger Med, Nador West Med) : Surveillance des commandes d'écriture sur les automates de distribution énergétique et équipements portuaires.
- **Transition Énergétique & Réseaux Électriques** (complexes solaires Noor, parcs éoliens, postes ONEE) : Alignement avec les exigences de résilience des infrastructures critiques et les directives **DGSSI** / Loi `05-20`.
- **Industrie & Procédés Continus** (boucles industrielles et pipelines) : Convergence entre fiabilité procédé (maintenance prédictive) et cybersécurité OT (détection d'intrusion).

### 5. Questions Fréquentes en Entretien
- **Q : Quelle est la structure exacte d'une trame Modbus-TCP ?**
  - *R* : Un en-tête MBAP de 7 octets (`Transaction ID` 2B, `Protocol ID = 0x0000` 2B, `Length` 2B, `Unit ID` 1B) suivi du PDU (`Function Code` 1B + données). `ot_analyzer.py` vérifie l'intégrité stricte `6 + Length == len(frame)` avant d'analyser les registres.
- **Q : Où placer GridPulse OT dans une architecture Purdue ?**
  - *R* : En écoute **passive** (port SPAN / TAP réseau) entre le niveau 2 (supervision SCADA/HMI) et le niveau 1 (automates PLC), sans jamais introduire de latence sur la boucle temps réel.
