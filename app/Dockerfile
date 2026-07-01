FROM node:20-alpine

WORKDIR /usr/src/app

COPY package.json ./
RUN npm install --omit=dev

COPY server.js generate_logs.js entrypoint.sh ./
RUN chmod +x entrypoint.sh

EXPOSE 3075

ENTRYPOINT ["./entrypoint.sh"]
