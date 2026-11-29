# WHY: prove NC-58 with a scratch HTTP mutation and exact restoration.
exec python3 "$(dirname "$0")/../brief17_http_mutations.py" --control NC-58 --log target/control-logs/17/nc-58.log "$@"
