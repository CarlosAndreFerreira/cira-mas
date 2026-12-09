#!/usr/bin/env bash
# Start the local Neo4j used by the knowledge graph. Run inside WSL:
#   bash scripts/neo4j_up.sh
# Auth is off because both ports are published on 127.0.0.1 only. Do not
# publish them on another interface without turning auth on.
set -euo pipefail

if docker ps --format '{{.Names}}' | grep -qx cira-neo4j; then
  echo "already running"
elif docker ps -a --format '{{.Names}}' | grep -qx cira-neo4j; then
  docker start cira-neo4j >/dev/null
else
  docker run -d --name cira-neo4j \
    -p 127.0.0.1:7687:7687 -p 127.0.0.1:7474:7474 \
    -e NEO4J_AUTH=none \
    -e NEO4J_server_memory_heap_max__size=1G \
    -v cira-neo4j-data:/data \
    neo4j:5-community >/dev/null
fi

for _ in $(seq 1 60); do
  if docker logs cira-neo4j 2>&1 | grep -q "Started\."; then
    docker exec cira-neo4j neo4j --version
    exit 0
  fi
  sleep 2
done
echo "Neo4j did not start in time" >&2
docker logs --tail 20 cira-neo4j >&2
exit 1
