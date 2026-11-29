#!/usr/bin/env python3
# WHY: the PR gate must refuse unavailable genuine controls without contacting a Docker daemon.
import sys
from release_common import Blocked
from release_controls import main

if __name__ == '__main__':
    try:
        sys.exit(main())
    except Blocked as error:
        print('BLOCKED: ' + str(error)); sys.exit(2)
    except (OSError, ValueError, AssertionError) as error:
        print('FAIL release controls: ' + str(error)); sys.exit(1)
