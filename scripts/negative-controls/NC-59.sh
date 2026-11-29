# WHY: prove NC-59 with a scratch HTTP mutation and exact restoration.
exec python3 "$(dirname "$0")/../brief17_http_mutations.py" --control NC-59 --log target/control-logs/17/nc-59.log "$@"
