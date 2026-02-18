"""
CTF AutoPwn CLI - Command-line interface.
"""

import asyncio
import sys
from pathlib import Path
from ctf_autopwn.orchestrator import CTFSolverOrchestrator
from ctf_autopwn.solvers import Challenge, ChallengeType


async def main():
    """Main CLI entry point."""
    import argparse

    parser = argparse.ArgumentParser(
        description="CTF AutoPwn - Autonomous CTF Challenge Solver",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Solve a web challenge
  ctf-autopwn "Web SQLi" --url http://challenge.example.com

  # Solve a crypto challenge
  ctf-autopwn "Encoded Flag" --file challenge.txt --category crypto

  # Solve a pwn challenge
  ctf-autopwn "Remote Pwn" --host pwn.ctf.example.com --port 9001
        """
    )

    parser.add_argument(
        "name",
        help="Challenge name"
    )

    parser.add_argument(
        "--file", "-f",
        help="Path to challenge file"
    )

    parser.add_argument(
        "--url", "-u",
        help="Challenge URL"
    )

    parser.add_argument(
        "--host", "-H",
        help="Challenge host (for remote challenges)"
    )

    parser.add_argument(
        "--port", "-p",
        type=int,
        help="Challenge port"
    )

    parser.add_argument(
        "--category", "-c",
        choices=["web", "crypto", "pwn", "reverse", "forensics", "osint", "misc"],
        help="Challenge category (auto-detected if not specified)"
    )

    parser.add_argument(
        "--flag-format",
        help="Flag format hint (e.g., 'flag{...}')"
    )

    parser.add_argument(
        "--timeout", "-t",
        type=int,
        default=300,
        help="Solver timeout in seconds (default: 300)"
    )

    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Verbose output"
    )

    parser.add_argument(
        "--web",
        action="store_true",
        help="Launch web dashboard"
    )

    args = parser.parse_args()

    # Launch web dashboard if requested
    if args.web:
        from ctf_autopwn.dashboard import launch_dashboard
        await launch_dashboard()
        return

    # Create challenge
    category = None
    if args.category:
        category_map = {
            "web": ChallengeType.WEB,
            "crypto": ChallengeType.CRYPTO,
            "pwn": ChallengeType.PWN,
            "reverse": ChallengeType.REVERSE,
            "forensics": ChallengeType.FORENSICS,
            "osint": ChallengeType.OSINT,
            "misc": ChallengeType.MISC,
        }
        category = category_map[args.category]

    challenge = Challenge(
        name=args.name,
        file_path=args.file,
        url=args.url,
        host=args.host,
        port=args.port,
        category=category or ChallengeType.UNKNOWN,
        flag_format=args.flag_format
    )

    # Solve
    orchestrator = CTFSolverOrchestrator()

    print(f"🎯 Solving: {args.name}")
    print(f"   File: {args.file or 'None'}")
    print(f"   URL: {args.url or 'None'}")
    print(f"   Host: {args.host or 'None'}:{args.port or 'N/A'}")
    print()

    try:
        result = await asyncio.wait_for(
            orchestrator.solve(challenge),
            timeout=args.timeout
        )

        # Report results
        print("=" * 60)
        if result.success:
            print("✅ SUCCESS!")
            print()
            print("Flags found:")
            for flag in result.flags:
                print(f"  🚩 {flag}")
        else:
            print("❌ No flags found")

        print()
        print(f"Solver: {result.solver}")
        print(f"Steps taken: {len(result.steps)}")

        if args.verbose and result.steps:
            print()
            print("Detailed steps:")
            for i, step in enumerate(result.steps, 1):
                print(f"\n{i}. {step.tool}")
                if step.output:
                    print(f"   Output: {step.output[:200]}...")

        sys.exit(0 if result.success else 1)

    except asyncio.TimeoutError:
        print(f"⏱️ Timeout after {args.timeout} seconds")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n🛑 Interrupted by user")
        sys.exit(130)
    except Exception as e:
        print(f"❌ Error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    asyncio.run(main())
