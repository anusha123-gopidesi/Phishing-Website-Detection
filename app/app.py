import sys
from pathlib import Path
import pandas as pd
import streamlit as st

sys.path.append(str(Path(__file__).resolve().parent.parent / "src"))
from predict import predict_url

st.set_page_config(page_title="Phishing Website Detector", page_icon="🛡️")
st.title("🛡️ AI-Based Phishing Website Detector")
st.write("Enter a website URL to check whether it looks like phishing.")

url = st.text_input("Website URL", placeholder="http://example.com/login")

if st.button("Check URL") and url.strip():
    result = predict_url(url.strip())
    prob = result["phishing_probability"]
    level = result["risk_level"]

    st.subheader("Result")
    if level == "High":
        st.error(f"⚠️ Likely PHISHING (risk: {prob:.0%})")
    elif level == "Medium":
        st.warning(f"⚠️ Suspicious (risk: {prob:.0%})")
    else:
        st.success(f"✅ Looks legitimate (risk: {prob:.0%})")
    st.progress(min(max(prob, 0.0), 1.0))
    st.write(f"**Risk level:** {level}")

    st.subheader("Why this result?")
    df = pd.DataFrame(result["reasons"])
    st.dataframe(df[["feature", "value", "direction"]], hide_index=True)
    st.bar_chart(df.set_index("feature")["impact"])

    st.subheader("Security recommendations")
    if level == "High":
        st.markdown("- Do **not** enter passwords or personal details\n"
                    "- Close the page and do not click any links on it\n"
                    "- Report the site to your IT team or the anti-phishing authority")
    elif level == "Medium":
        st.markdown("- Verify the website address carefully\n"
                    "- Open the official site by typing its address yourself\n"
                    "- Avoid sharing sensitive information")
    else:
        st.markdown("- Still check for the padlock and the correct spelling of the domain\n"
                    "- Never share OTPs or passwords through links sent by message")