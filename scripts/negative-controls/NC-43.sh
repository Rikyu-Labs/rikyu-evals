# WHY: prove NC-43 fails at its intended guard and returns green after restoration.
exec python3 "$(dirname "$0")/../negative_controls.py" NC-43 "$@"
