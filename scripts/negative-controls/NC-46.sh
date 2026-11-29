# WHY: prove NC-46 fails at its intended guard and returns green after restoration.
exec python3 "$(dirname "$0")/../negative_controls.py" NC-46 "$@"
