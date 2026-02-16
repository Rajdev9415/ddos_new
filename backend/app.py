from flask import Flask, request, jsonify
from flask_cors import CORS
import joblib
import numpy as np

app = Flask(__name__)
CORS(app)  # Allow frontend to connect

# Load models
try:
    model = joblib.load("model/packet_classifier.pkl")
    scaler = joblib.load("model/scaler.pkl")
    encoder = joblib.load("model/encoders.pkl")
    print("✓ Models loaded successfully")
except Exception as e:
    print(f"⚠️ Error loading models: {e}")
    model = None
    scaler = None
    encoder = None

@app.route("/predict", methods=["POST"])
def predict():
    try:
        data = request.json
        features = data.get("features")

        if not features:
            return jsonify({"error": "No features provided"}), 400

        if model is None:
            # Fallback: Simple rule-based prediction
            # If packet length > 1000 or suspicious port, mark as malicious
            suspicious_ports = [22, 23, 3389, 445, 1433, 3306]
            
            if len(features) >= 4:
                length = features[1]
                dst_port = features[3]
                
                if length > 1500 or dst_port in suspicious_ports:
                    return jsonify({"prediction": "malicious"})
            
            return jsonify({"prediction": "benign"})

        # Preprocess
        features_array = np.array(features).reshape(1, -1)
        scaled = scaler.transform(features_array)
        
        # Predict
        result = model.predict(scaled)[0]
        
        # Convert result to string
        prediction = "malicious" if result == 1 or str(result).lower() == "malicious" else "benign"

        return jsonify({"prediction": prediction})

    except Exception as e:
        print(f"Prediction error: {e}")
        return jsonify({"error": str(e), "prediction": "benign"}), 200

@app.route("/")
def home():
    status = "Models loaded" if model else "Models not loaded (using fallback)"
    return jsonify({
        "message": "DDoS Detection Backend Running!",
        "status": status
    })

@app.route("/health")
def health():
    return jsonify({
        "status": "healthy",
        "model_loaded": model is not None
    })

if __name__ == "__main__":
    print("\n🚀 Starting Flask Backend...")
    print("📍 Backend URL: http://localhost:5000")
    print("🔗 Make sure your React app connects to this URL\n")
    app.run(host="0.0.0.0", port=5000, debug=True)