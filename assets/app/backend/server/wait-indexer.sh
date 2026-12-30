#!/bin/bash
# Wait (max ~180s) for wazuh-indexer security to initialize. Unauthenticated
# requests return plain text even when healthy, so probe WITH the indexer
# credentials from the service EnvironmentFile; ready == JSON body.
# Always exit 0 so xdr-api never blocks forever.
for i in $(seq 1 60); do
  body=$(curl -sk --max-time 3 -u "$WAZUH_INDEXER_USER:$WAZUH_INDEXER_PASS" https://127.0.0.1:9200/ 2>/dev/null | head -c 1)
  if [ "$body" = "{" ]; then exit 0; fi
  sleep 3
done
exit 0
