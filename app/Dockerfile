# The findings app (docs/design.md, D19). Built on the findings box from this
# repository's git URL at a commit, by findings-app-deploy.

FROM node:24-slim AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build && npm prune --omit=dev

# Node 24 runs the server's TypeScript directly by stripping its types, so
# there is no compile step and the image carries src/ as written.
FROM node:24-slim
WORKDIR /app
COPY --from=build /app/package.json ./
COPY --from=build /app/node_modules node_modules
COPY --from=build /app/dist dist
COPY --from=build /app/src src
USER node
EXPOSE 8080
CMD ["node", "src/server/main.ts"]
