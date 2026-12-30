# TEMPLATE ONLY - Zeek is a later phase. Do not deploy.
# Placeholder values in {{...}}. Review against the official Zeek
# documentation when Zeek is added after core visibility works.
redef Site::local_nets += { {{EXERCISE_SUBNET}} };
# Protocol logs to enable are decided with the blue team during the
# monitoring phase; keep log volume within the surveyed storage budget.
