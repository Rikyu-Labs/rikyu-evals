# WHY: prove NC-57 with a scratch HTTP mutation and exact restoration.
exec python3 "$(dirname "$0")/../brief17_http_mutations.py" --control NC-57 --log target/control-logs/17/nc-57.log "$@"
