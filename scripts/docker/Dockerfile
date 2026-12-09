# 构建上下文 = 仓库根（scripts/docker/docker-compose.yml / docker-compose.mysql.yml 的 context: ../../）。
# 先在仓库根执行 ./gradlew :uiam-server:bootJar 产出 boot jar，再构建镜像。
FROM eclipse-temurin:21-jre

LABEL maintainer="UIAM Team"
LABEL description="UIAM Server - Universal Identity and Access Management"

WORKDIR /app

# 复制构建产物（boot jar；-plain / -sources 等多余 jar 由根 .dockerignore 排除）
COPY uiam-server/build/libs/uiam-server-*.jar app.jar

# 复制配置文件
COPY uiam-server/src/main/resources/application.yml application.yml
COPY uiam-server/src/main/resources/application-prod.yml application-prod.yml
COPY uiam-server/src/main/resources/application-pg.yml application-pg.yml
COPY uiam-server/src/main/resources/application-mysql.yml application-mysql.yml

# prod profile 写 /var/log/uiam-server/application.log（application-prod.yml logging.file.name）
RUN mkdir -p /var/log/uiam-server

# 暴露端口
EXPOSE 8081

# 启动应用
ENTRYPOINT ["java", "-jar", "app.jar"]
