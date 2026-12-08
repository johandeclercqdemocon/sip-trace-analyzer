# The 'web' container: stage 1 builds the React page with Node, stage 2 serves it
# with nginx. Rebuilt by make up whenever web/ changes.
FROM node:22-alpine AS build
WORKDIR /src
COPY web/package.json ./
RUN npm install
COPY web/ ./
RUN npm run build

FROM nginx:alpine
# As a template: the image substitutes ${SIPTRACE_MAX_UPLOAD_MB} and writes conf.d/default.conf.
COPY web/nginx.conf /etc/nginx/templates/default.conf.template
COPY --from=build /src/dist /usr/share/nginx/html
EXPOSE 80
