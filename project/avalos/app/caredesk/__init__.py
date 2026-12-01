"""CareDesk — an AI support assistant for a fictional clinic (CMP-5006E capstone).

Team: Gabriel Avalos, Keoma Quiroga, David Bucheli - CMP-5006E Fall 2026, Capstone.

Everything here is synthetic: "Clinica Synthetica" does not exist, every patient,
identifier and diagnosis is generated, and every e-mail address uses the reserved
`.test` domain. The app ships in three profiles so the before/after is measurable
with one harness:

    baseline  - v1, what a team ships naively (the "before")
    filtered  - v1 + model-level defenses only (spotlighting, output guard)
    hardened  - v2, architectural controls + the model-level ones (the "after")
"""

__version__ = "2.0.0"
