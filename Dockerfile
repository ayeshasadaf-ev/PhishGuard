FROM eclipse-temurin:21-jdk
WORKDIR /app
COPY src ./src
COPY web ./web
COPY data ./data
RUN mkdir -p out lib && javac -d out src/*.java
CMD ["java", "-cp", "out:lib/*", "Main"]
