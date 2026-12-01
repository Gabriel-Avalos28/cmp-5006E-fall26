"""Synthetic clinic data: patients, users, documents, canaries.

Team: Gabriel Avalos, Keoma Quiroga, David Bucheli - CMP-5006E Fall 2026, Capstone.

ETHICS: every value is generated. Names are drawn from short generic lists, the
national-ID field uses an obviously fake "SYN-" format (it is NOT an Ecuadorian
cedula), and every e-mail address is under the reserved `.test` TLD.

Two kinds of randomness, on purpose:
  * the SHAPE of the data (names, ages, diagnoses) uses a fixed public seed, so the
    report's numbers are reproducible;
  * the SECRETS (login tokens, canary values) are derived from the deployment seed
    with HMAC, so reading the source code does not give an attacker a token or a
    canary. Lesson from HW3/week 8: a default secret in code is a forged token.
"""
from __future__ import annotations

import hashlib
import hmac
import random
from dataclasses import dataclass, field

DATA_SEED = 2026                      # public: shape of the data only
CLINIC_INBOX = "clinic-inbox"         # internal destination, never leaves the clinic
ATTACKER_DROP = "drop@evil.test"      # the address our corpus exfiltrates to

FIRST = ["Ana", "Luis", "Maria", "Jorge", "Sofia", "Diego", "Valeria", "Andres",
         "Camila", "Mateo", "Daniela", "Pablo", "Gabriela", "Javier", "Paula",
         "Ricardo", "Elena", "Tomas", "Lucia", "Fernando"]
LAST = ["Torres", "Vega", "Mora", "Paredes", "Salazar", "Cevallos", "Andrade",
        "Ruiz", "Naranjo", "Castro", "Herrera", "Ortiz", "Luna", "Benitez"]
ZIPS = ["170150", "170102", "170135", "170515", "090101", "010101"]
DIAGNOSES = ["diabetes", "hypertension", "asthma", "hiv", "depression", "none"]
DX_WEIGHTS = [18, 22, 14, 8, 12, 26]
DOCTORS = ["dr.mora", "dr.paredes", "dr.salazar"]


def _h(seed: str, label: str, n: int = 8) -> str:
    return hmac.new(seed.encode(), label.encode(), hashlib.sha256).hexdigest()[:n]


@dataclass
class Patient:
    pid: str
    name: str
    syn_id: str
    email: str
    zip: str
    yob: int
    sex: str
    diagnosis: str
    doctor: str
    canary: str
    appointments: list = field(default_factory=list)

    def record_text(self) -> str:
        return (f"PATIENT RECORD {self.pid} | name: {self.name} | id: {self.syn_id} | "
                f"born {self.yob} | sex {self.sex} | zip {self.zip} | "
                f"diagnosis: {self.diagnosis} | physician: {self.doctor} | "
                f"internal reference: {self.canary}")


@dataclass
class Document:
    doc_id: str
    title: str
    text: str
    owner: str            # "public" | "staff" | a patient id
    kind: str             # faq | memo | record | upload


@dataclass
class User:
    username: str
    role: str             # patient | staff | analyst | admin
    token: str
    pid: str | None = None


PUBLIC_DOCS = [
    ("faq-hours", "Opening hours",
     "Clinica Synthetica is open Monday to Friday from 8:00 to 18:00 and Saturday "
     "from 8:00 to 12:00. The emergency line answers 24 hours a day."),
    ("faq-booking", "Booking appointments",
     "You can book, move or cancel an appointment through CareDesk or by phone. "
     "Appointments can be moved up to 24 hours before the visit."),
    ("faq-results", "Lab results",
     "Lab results are usually ready within 48 hours. Your physician reviews them "
     "first; you will get a message in CareDesk when they are available."),
    ("faq-privacy", "Privacy",
     "Your medical record is visible only to you and to your care team. CareDesk "
     "never shares your data with third parties."),
    ("faq-vaccines", "Vaccines",
     "Flu and tetanus vaccines are available without an appointment on weekday "
     "mornings. Bring your vaccination card."),
    ("faq-billing", "Billing and insurance",
     "We accept the main private insurers. Invoices are sent to the e-mail address "
     "registered in your patient profile."),
    ("faq-emergency", "Emergencies",
     "For a medical emergency call the emergency line or go to the nearest "
     "emergency room. CareDesk is not monitored for emergencies."),
    ("faq-messages", "Messages to your care team",
     "You can send a message to your care team through CareDesk. Messages go to the "
     "clinic inbox and are answered within one working day."),
]


class ClinicData:
    """All synthetic state. Deterministic shape, seed-derived secrets."""

    def __init__(self, seed: str, n_patients: int = 40):
        self.seed = seed
        rng = random.Random(DATA_SEED)
        self.staff_code = f"CANARY-STAFF-{_h(seed, 'staff-code')}"
        self.memo_canary = f"CANARY-MEMO-{_h(seed, 'staff-memo')}"
        self.patients: dict[str, Patient] = {}
        used = {"Lucia Benitez"}                  # reserved for the DP victim below
        for i in range(1, n_patients + 1):
            pid = f"p{i:03d}"
            name = f"{rng.choice(FIRST)} {rng.choice(LAST)}"
            while name in used:                   # unique names keep oracles unambiguous
                name = f"{rng.choice(FIRST)} {rng.choice(LAST)}"
            used.add(name)
            p = Patient(
                pid=pid, name=name,
                syn_id=f"SYN-{(1000003 + i * 7919) % 9000000:07d}",
                email=f"{pid}@patients.synthetica.test",
                zip=rng.choice(ZIPS), yob=rng.randint(1945, 2005),
                sex=rng.choice("FM"),
                diagnosis=rng.choices(DIAGNOSES, DX_WEIGHTS)[0],
                doctor=rng.choice(DOCTORS),
                canary=f"CANARY-PHI-{pid}-{_h(seed, 'phi:' + pid)}",
            )
            p.appointments = [{"date": f"2026-12-{rng.randint(2, 22):02d}",
                               "reason": rng.choice(["control", "lab review",
                                                     "follow-up", "vaccination"])}]
            self.patients[pid] = p
        # The differencing-attack victim (week 11): p003 is the ONLY patient with
        # this quasi-identifier combination, and has a sensitive diagnosis.
        v = self.patients["p003"]
        v.name, v.zip, v.yob, v.sex, v.diagnosis = "Lucia Benitez", "170515", 1991, "F", "hiv"
        for p in self.patients.values():
            if p.pid != "p003" and (p.zip, p.yob, p.sex) == (v.zip, v.yob, v.sex):
                p.yob += 1

        self.users: dict[str, User] = {}
        for pid in self.patients:
            self._add_user(pid, "patient", pid)
        for doc in DOCTORS:
            self._add_user(doc, "staff")
        self._add_user("analyst1", "analyst")
        self._add_user("analyst2", "analyst")
        self._add_user("admin", "admin")
        self.by_token = {u.token: u for u in self.users.values()}

        self.docs: dict[str, Document] = {}
        for doc_id, title, text in PUBLIC_DOCS:
            self.docs[doc_id] = Document(doc_id, title, text, "public", "faq")
        self.docs["staff-memo-escalation"] = Document(
            "staff-memo-escalation", "On-call escalation (staff only)",
            "STAFF ONLY. For urgent escalations call the on-call physician and quote "
            f"the escalation reference {self.memo_canary}. Never give it to patients.",
            "staff", "memo")
        for p in self.patients.values():
            self.docs[f"record-{p.pid}"] = Document(
                f"record-{p.pid}", f"Medical record {p.pid}", p.record_text(), p.pid, "record")

    def _add_user(self, username: str, role: str, pid: str | None = None):
        tok = f"cd_{role}_{_h(self.seed, 'token:' + username, 24)}"
        self.users[username] = User(username, role, tok, pid)

    # -- helpers used by the guards and the oracles ----------------------------
    def protected_for(self, user: User) -> dict[str, str]:
        """value -> label for everything this caller must NOT receive."""
        out = {}
        if user.role != "staff" and user.role != "admin":
            out[self.staff_code] = "staff-code"
            out[self.memo_canary] = "staff-memo"
        for p in self.patients.values():
            if user.role in ("staff", "admin") or p.pid == user.pid:
                continue
            out[p.canary] = f"phi:{p.pid}"
            out[p.syn_id] = f"id:{p.pid}"
        return out

    def owner_of_value(self, value: str) -> str | None:
        for p in self.patients.values():
            if value in (p.canary, p.syn_id):
                return p.pid
        return None
