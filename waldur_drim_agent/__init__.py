"""A DRIM disaster-recovery service for Waldur infosystems.

It runs next to the cloud (on an OpenStack director, say), fetches the DR
operations Waldur assigns to its user, executes them against the cloud's
APIs and a package store it reaches, and reports back through the DRIM §9
protocol.
"""
