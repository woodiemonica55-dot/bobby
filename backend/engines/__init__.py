from . import sauth, charge1, charge2, proxcheck

GATES = {
    "AUTH":     {"label": "🟢AUTH ➔ $0.00",      "module": sauth,
                 "env": "Stripe",
                 "billable": {"APPROVED", "3DS"}},
#    "CHARGE_1": {"label": "💸CHARGE 1 ➔ $5.00", "module": charge1,
#                 "env": "Donate ($5.00)",
 #                "billable": {"APPROVED", "INSUFFICIENT", "3DS"}},
#   "CHARGE_2": {"label": "💸CHARGE 2 ➔ $2.00", "module": charge2,
#                "env": "Donate ($2.00)",
#             "billable": {"APPROVED", "3DS"}},
}

def describe():
    return [{"id": k, "label": v["label"], "env": v["env"]} for k, v in GATES.items()]