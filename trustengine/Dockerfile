FROM python:3.12-slim

# Not root: it only reads the logs and writes its own state. A new volume
# mounted on /state takes the owner of this directory.
RUN install -d -o nobody -g nogroup /state

WORKDIR /app
COPY . trustengine/

USER nobody
ENV PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python", "-m", "trustengine.live"]
