"""Run the shared native stored-record scenario with the .NET client on Linux."""
import argparse
from pathlib import Path
from java_record_client import run

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("api", "cli", "dotnet", "assembly", "results"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    run(args.api, args.cli, None, None, [], args.results, dotnet=(args.dotnet, args.assembly))
