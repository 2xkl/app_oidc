docker build -t sadid .
docker run -v $(pwd)/private.pem:/app/private.pem:ro -p 8000:8000 sadid

openssl genrsa -out private.pem 2048
openssl rsa -in private.pem -pubout -out public.pem