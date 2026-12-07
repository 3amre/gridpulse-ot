# GridPulse OT — Banc d'Analyse d'Anomalies Modbus-TCP & Télémétrie SCADA

**GridPulse OT** est un atelier d'analyse de cybersécurité OT (Operational Technology / ICS) et de télémétrie industrielle **sans aucune dépendance externe**, développé uniquement avec la **bibliothèque standard Python 3** et **HTML5 / CSS3 / JavaScript ES6+ natif** avec graphiques `<svg>` personnalisés.

Conçu pour les boucles de régulation d'infrastructures critiques (dessalement et distribution d'eau, postes électriques, automatisation portuaire et procédés industriels), GridPulse OT combine l'inspection octet par octet du protocole Modbus-TCP avec une **vérification d'invariants physiques** afin de détecter les commandes malveillantes et l'usurpation silencieuse de capteurs.

---

## Capacités Principales

- **Zéro Dépendance Externe** : Aucun `pip install`, `npm install`, `yarn` ou paquet tiers. Fonctionne immédiatement avec Python 3 standard (`http.server`, `sqlite3`, `struct`, `statistics`, `json`, `math`, `threading`, `random`).
- **Codec Modbus-TCP ADU/PDU en `struct` pur (`ot_analyzer.py`)** :
  - Encode et décode l'**en-tête MBAP sur 7 octets** (`>HHHB` : Transaction ID, Protocol ID, Length, Unit ID) et les **PDU** pour les codes fonction `0x01`–`0x06`, `0x10` ainsi que les trames d'exception (`FC | 0x80`).
  - Valide la longueur déclarée MBAP, l'identifiant de protocole (`0x0000`) et la cohérence des champs face aux trames malformées.
- **Moteur Multi-Couches d'Anomalies & d'Invariants Physiques (`ot_analyzer.py`)** :
  1. **Politique d'Accès OT** : Détecte les écritures non autorisées (`0x05`, `0x06`, `0x10`) depuis des adresses IP hors liste blanche HMI (`10.20.4.10`, `10.20.4.11`), les écritures hors fenêtre de maintenance (`40006 == 0`) et les rafales d'écritures (*write bursts*).
  2. **Enveloppe de Sûreté & Taux de Variation (RoC)** : Contrôle les bornes physiques et les sauts brusques sur les registres `40001`–`40006` (Pression, Débit, Vanne %, Consigne, Variateur Pompe Hz, Mode Maintenance).
  3. **Invariant Physique Hydraulique** : Calcule le débit attendu $\hat{Q}$ à partir de la fréquence pompe, de l'ouverture de vanne et de la contre-pression afin de détecter le fonctionnement à vanne fermée (*deadhead*) ou la falsification de capteurs lorsque $|Q - \hat{Q}|$ diverge.
  4. **Dérive Statistique Glissante (Z-Score)** : Utilise `statistics.mean` et `statistics.pstdev` sur fenêtre glissante pour repérer les dérives progressives de capteurs.
- **Persistance SQLite & API REST (`run.py`, `server.py`)** :
  - `GET /api/health` — État du service, compteurs d'alertes et disponibilité.
  - `GET /api/telemetry` — Série chronologique des registres automate (PLC), catalogue de registres et dernière trame décodée.
  - `POST /api/telemetry/simulate` — Injecte les scénarios `normal_step`, `unsafe_setpoint`, `write_burst`, `invariant_violation`, `sensor_drift` ou `malformed_frame`.
  - `GET /api/alerts` & `POST /api/alerts/ack` — Flux d'alertes filtrable par sévérité et acquittement opérateur.
  - `GET /api/analytics/invariants` — Résidus physiques, répartition des codes fonction et score de posture OT.
- **Interface SCADA Web (`web/`)** :
  - Chronologie `<svg>` interactive des variables procédé avec bande de sûreté et marqueurs cliquables.
  - Graphique `<svg>` d'invariant physique ($Q$ mesuré vs $\hat{Q}$ théorique).
  - Décodeur hexadécimal MBAP + PDU et table temps réel des registres `40001`–`40006`.

---

## Structure du Projet

```text
.
├── run.py                    # Point d'entrée CLI, initialisation SQLite, --self-test, serveur
├── server.py                 # Serveur HTTP threadé, API REST et fichiers statiques
├── ot_analyzer.py            # Codec Modbus-TCP (struct) et moteur d'invariants physiques
├── gridpulse_ot.db           # Base SQLite générée automatiquement au lancement
├── web/
│   ├── index.html            # Console SCADA
│   ├── css/style.css         # Thème industriel sombre haute lisibilité
│   └── js/app.js             # Graphiques SVG natifs, client API et décodeur hexadécimal
├── README.md                 # Documentation anglaise
├── README_FR.md              # Documentation française
└── INTERVIEW_GUIDE_EN_FR.md  # Guide d'entretien bilingue EN/FR (convergence IT/OT)
```

---

## Démarrage Rapide

1. **Vérifier la syntaxe et exécuter l'auto-test intégré** :
   ```bash
   python3 -m py_compile ot_analyzer.py server.py run.py
   python3 run.py --self-test
   ```
2. **Lancer le banc d'analyse** (génère 120 points initiaux incluant des incidents simulés) :
   ```bash
   python3 run.py
   ```
   Ouvrir [http://127.0.0.1:8103](http://127.0.0.1:8103) dans un navigateur.
3. **Options utiles** :
   ```bash
   python3 run.py --reseed           # Réinitialiser gridpulse_ot.db
   python3 run.py --port 8105        # Utiliser un port personnalisé
   ```
