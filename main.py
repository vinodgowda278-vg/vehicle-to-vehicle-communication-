import json

from simulation.network_simulator import Network
from simulation.scenarios import MESSAGES, RECEIVERS


def main():
    network = Network()
    sender = network.register("VEHICLE_001")
    network.register("VEHICLE_002")
    results = [network.authenticate(sender.identity, RECEIVERS[0], protocol, MESSAGES["hazard"])
               for protocol in ("ecdsa", "schnorr-or")]
    print(json.dumps(results, indent=2))
    return 0 if all(record["result"]["accepted"] for record in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())

