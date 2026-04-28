#!/bin/bash
ES_URL="http://localhost:9200"
ES_USER="elastic:changeme"
INDEX="logs-macos.unified-default"

log stream --predicate 'eventMessage contains "sudo" OR eventMessage contains "ssh" OR eventMessage contains "authentication"' --style ndjson 2>/dev/null | while read line; do
  TIMESTAMP=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  MESSAGE=$(echo "$line" | python3 -c "
import sys, json
try:
    d = json.load(sys.stdin)
    print(json.dumps({
        '@timestamp': '$TIMESTAMP',
        'message': d.get('eventMessage', ''),
        'process': d.get('processImagePath', ''),
        'pid': d.get('processID', 0),
        'host': {'name': 'your-hostname-here'}
    }))
except:
    pass
" 2>/dev/null)
  if [ ! -z "$MESSAGE" ]; then
    curl -s -u $ES_USER \
      -X POST "$ES_URL/$INDEX/_doc" \
      -H "Content-Type: application/json" \
      -d "$MESSAGE" > /dev/null
  fi
done
