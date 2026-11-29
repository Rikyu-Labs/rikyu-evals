# WHY: prove NC-05 fails at its intended guard and returns green after restoration.
exec python3 "$(dirname "$0")/../negative_controls.py" NC-05 "$@"
