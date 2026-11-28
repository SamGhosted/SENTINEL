FROM node:latest
ENV DB_PASSWORD=Sup3rS3cretValue
RUN curl -fsSL https://get.example.com/install.sh | sh
COPY . /app
CMD ["node", "/app/server.js"]
