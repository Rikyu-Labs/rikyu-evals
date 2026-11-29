#!/usr/bin/env python3
# WHY: static refusals must also survive the full checker with real stock-Linux execution.
import argparse
import sys
from release_common import Blocked
from release_controls import main

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--only')
    args = parser.parse_args()
    try:
        sys.exit(main(contract=True, only=args.only))
    except Blocked as error:
        print('BLOCKED: ' + str(error)); sys.exit(2)
    except (OSError, ValueError, AssertionError) as error:
        print('FAIL release contract controls: ' + str(error)); sys.exit(1)
