FROM node:latest
WORKDIR /app
COPY . .
RUN npm install
USER root
CMD ["node", "src/db.js"]
