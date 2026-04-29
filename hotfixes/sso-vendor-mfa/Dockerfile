FROM northamerica-northeast2-docker.pkg.dev/my-newsproject-28064/ovbiedo-new/sso-api:53175cb510cc145fb38fdb4ed80f6df69755fab1

WORKDIR /home/sso-service

COPY auth.controller.ts src/auth/auth.controller.ts
COPY auth.service.ts src/auth/auth.service.ts

RUN npm run build
