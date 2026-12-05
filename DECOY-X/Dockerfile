FROM python:3.12-slim
RUN useradd -m -u 10002 monitor
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app app
COPY run.py .
RUN mkdir -p data && chown monitor data
ENV MONITOR_HOST=0.0.0.0
USER monitor
EXPOSE 5000
CMD ["python", "run.py"]
