# Glama build (T-218): arranca el servidor MCP @b2b-handshake-manifest/mcp por
# stdio sin secretos (verify/fit funcionan sin llave; create/accept requieren
# env del usuario, no se usan en el chequeo de introspección).
FROM node:20-alpine
WORKDIR /app
COPY packages/mcp-server/package.json ./package.json
COPY packages/mcp-server/server.js ./server.js
COPY packages/mcp-server/server.json ./server.json
COPY packages/mcp-server/bin ./bin
COPY packages/mcp-server/lib ./lib
CMD ["node", "bin/cli.js"]
