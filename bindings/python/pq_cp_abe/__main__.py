# SPDX-License-Identifier: Apache-2.0
"""Compatibility entry point for python -m pq_cp_abe and console scripts."""
def main(argv=None):
    import sys
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "agent-kit":
        from pq_cp_abe_agent_kit import main as agent_main
        return agent_main(args[1:])
    from .cli.main import main as crypto_main
    return crypto_main(args)

if __name__ == "__main__":
    raise SystemExit(main())
