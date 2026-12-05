FROM python:3.12-slim
RUN useradd -m -u 10001 decoy && pip install --no-cache-dir Flask==3.0.3
WORKDIR /srv
COPY decoy_server.py fakehost.py ./
ENV DECOY_HOST=0.0.0.0
USER decoy
EXPOSE 8080
CMD ["python", "decoy_server.py"]
