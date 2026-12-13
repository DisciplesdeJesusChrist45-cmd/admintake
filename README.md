\# admintake



Moteur déterministe de prise de contrôle de panneau d'administration.

Recon -> modèle de cible -> planner pondéré -> exécution -> oracle ->

classification d'échec -> replanification.



Aucune IA, aucune clé, aucun compte. Le comportement est reproductible :

même cible, même plan, même rapport.



\## Installation

&#x20;   python3 -m venv .venv

&#x20;   source .venv/bin/activate

&#x20;   pip install -r requirements.txt



\## Usage

&#x20;   python main.py --target https://exemple.com --dry-run

&#x20;   python main.py --target https://exemple.com --profile safe

&#x20;   python main.py --target https://exemple.com --phases recon,discovery,access



\## Garde-fous

\- token bucket par hôte, cadence divisée automatiquement sur 429

\- budget global et plafond par phase

\- détection de lockout, gel de la phase d'authentification

\- cache négatif, déduplication, backoff sur WAF



Usage interne, sur cibles autorisées.

