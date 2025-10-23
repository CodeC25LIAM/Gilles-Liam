# app.py - Password Tools (Streamlit)
import streamlit as st
import re
import math
import bcrypt
import base64

st.set_page_config(page_title="Password-Tools", layout="centered")

st.title("🔐 Password-Tools (démonstration pédagogique)")
st.write("Analyse de la force d'un mot de passe et démonstration de hachage (bcrypt). **Ne jamais** coller des mots de passe réels ici si l'app est publique.")

# -------------------------
# Fonctions utilitaires
# -------------------------
def score_password(pw: str):
    length = len(pw)
    categories = sum([
        bool(re.search(r"[a-z]", pw)),
        bool(re.search(r"[A-Z]", pw)),
        bool(re.search(r"[0-9]", pw)),
        bool(re.search(r"[^A-Za-z0-9]", pw)),
    ])
    charset_size = 0
    if re.search(r"[a-z]", pw): charset_size += 26
    if re.search(r"[A-Z]", pw): charset_size += 26
    if re.search(r"[0-9]", pw): charset_size += 10
    if re.search(r"[^A-Za-z0-9]", pw): charset_size += 32
    entropy = round(len(pw) * (math.log2(charset_size) if charset_size else 0), 1)
    score = min(100, int(entropy * 3))
    return score, entropy, categories

def advice(pw: str):
    suggestions = []
    if len(pw) < 12:
        suggestions.append("Allonge ton mot de passe à au moins 12 caractères.")
    if not re.search(r"[A-Z]", pw):
        suggestions.append("Ajoute des lettres majuscules.")
    if not re.search(r"[a-z]", pw):
        suggestions.append("Ajoute des lettres minuscules.")
    if not re.search(r"[0-9]", pw):
        suggestions.append("Ajoute des chiffres.")
    if not re.search(r"[^A-Za-z0-9]", pw):
        suggestions.append("Ajoute des symboles (ex: !@#$%).")
    if not suggestions:
        suggestions.append("Ton mot de passe semble solide — utilise un gestionnaire de mots de passe pour stocker des mots de passe uniques.")
    return suggestions

def hash_password(password: str) -> bytes:
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode('utf-8'), salt)
    return hashed

def check_password(password: str, hashed: bytes) -> bool:
    return bcrypt.checkpw(password.encode('utf-8'), hashed)

# -------------------------
# UI
# -------------------------
tab1, tab2, tab3 = st.tabs(["Analyse (local)", "Hachage (local)", "Sécurité & Déploiement"])

with tab1:
    st.header("🔎 Analyse de force (exécutée localement dans l'app)")
    pw = st.text_input("Entrez un mot de passe à analyser (affiché en clair ici) :", type="default")
    if pw:
        score, entropy, categories = score_password(pw)
        st.metric("Score estimé", f"{score}/100")
        st.write(f"Entropie approximative : **{entropy} bits**")
        st.write(f"Catégories utilisées : **{categories}** (minuscules/majuscules/chiffres/symboles)")
        st.write("Conseils :")
        for s in advice(pw):
            st.write("• " + s)

with tab2:
    st.header("🔐 Hachage avec bcrypt (exécuté en mémoire)")
    st.write("Saisis un mot de passe à hacher. Le hash est généré **en mémoire** et affiché (pour démonstration). **Ne stocke pas** de vrais mots de passe ici si l'app est publique.")
    secret = st.text_input("Mot de passe à hacher :", type="password")
    if st.button("Générer le hash"):
        if not secret:
            st.error("Saisis un mot de passe d'abord.")
        else:
            hashed = hash_password(secret)
            # afficher en base64 pour lisibilité
            b64 = base64.b64encode(hashed).decode('utf-8')
            st.code(b64)
            st.success("Hash généré (en mémoire).")
            st.session_state["last_hash"] = hashed

    st.write("Vérifier contre le dernier hash généré (session uniquement):")
    test = st.text_input("Réessayer le mot de passe :", type="password", key="test_pw")
    if st.button("Vérifier"):
        last = st.session_state.get("last_hash")
        if not last:
            st.error("Aucun hash enregistré dans la session. Génère d'abord un hash.")
        else:
            ok = check_password(test, last)
            if ok:
                st.success("✔ Mot de passe correct (correspond au hash).")
            else:
                st.error("✖ Mot de passe incorrect.")

with tab3:
    st.header("⚠️ Conseils de sécurité et déploiement")
    st.write("""
- **Ne jamais** envoyer ou stocker de mots de passe réels dans une appli publique.  
- Cette application est **pédagogique** : si tu veux déployer, utilise des exemples ou génère des mots de passe de test localement.  
- Pour une vraie application : hache côté serveur, stocke seulement le hash, utilise TLS (https) et protège l'accès.
""")
    st.subheader("Déploiement simple (Streamlit Community Cloud)")
    st.write("""
1. Mets ton code dans un dépôt GitHub (fichier `app.py` et `requirements.txt`).  
2. Va sur Streamlit Community Cloud, connecte-toi avec GitHub, clique sur *Create app* et choisis ton dépôt/branch/fichier `app.py`.  
3. Clique *Deploy* — ton application aura une URL publique.  
Voir la doc officielle Streamlit pour les détails.  
""")
    st.info("Docs Streamlit pour déployer: https://docs.streamlit.io/deploy/streamlit-community-cloud")
