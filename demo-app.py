import streamlit as st
import requests
import time
import re
import os
from dotenv import load_dotenv

load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")

if not VT_API_KEY or not ABUSEIPDB_API_KEY:
    st.error("Error: No se encontraron las claves API.")
    st.info("Por favor, asegúrate de tener un archivo .env en el mismo directorio con las variables VT_API_KEY y ABUSEIPDB_API_KEY.")
    st.stop() 

def get_virustotal_report(ioc_type, ioc_value):
    """Obtiene un reporte de VirusTotal para un IP, Dominio, o Hash."""
    
    if ioc_type == 'ip':
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc_value}"
    elif ioc_type == 'domain':
        url = f"https://www.virustotal.com/api/v3/domains/{ioc_value}"
    elif ioc_type == 'hash':
        url = f"https://www.virustotal.com/api/v3/files/{ioc_value}"
    else:
        return None
        
    headers = {"x-apikey": VT_API_KEY}
    
    try:
        response = requests.get(url, headers=headers)
        if response.status_code == 200:
            return response.json()
        else:
            st.error(f"Error en API VirusTotal (HTTP {response.status_code}): {response.text}")
            return None
    except requests.exceptions.RequestException as e:
        st.error(f"Excepción en la conexión a VirusTotal: {e}")
        return None

def get_abuseipdb_report(ip):
    """Obtiene un reporte de AbuseIPDB para una IP."""
    url = 'https://api.abuseipdb.com/api/v2/check'
    params = {'ipAddress': ip, 'maxAgeInDays': '90', 'verbose': True}
    headers = {'Accept': 'application/json', 'Key': ABUSEIPDB_API_KEY}
    
    try:
        response = requests.get(url, params=params, headers=headers)
        if response.status_code == 200:
            return response.json()
        else:
            st.error(f"Error en API AbuseIPDB (HTTP {response.status_code}): {response.text}")
            return None
    except requests.exceptions.RequestException as e:
        st.error(f"Excepción en la conexión a AbuseIPDB: {e}")
        return None

def detect_ioc_type(ioc_input):
    """Detecta si el input es IP, Hash (MD5, SHA1, SHA256), o Dominio."""
    # Expresión regular para IP v4
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ioc_input):
        return 'ip'
    # Expresión regular para dominios (simple)
    if re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", ioc_input):
        return 'domain'
    # Detección de Hashes por longitud
    if len(ioc_input) == 32 and re.match(r"^[a-f0-9]{32}$", ioc_input, re.IGNORECASE):
        return 'hash' # MD5
    if len(ioc_input) == 40 and re.match(r"^[a-f0-9]{40}$", ioc_input, re.IGNORECASE):
        return 'hash' # SHA1
    if len(ioc_input) == 64 and re.match(r"^[a-f0-9]{64}$", ioc_input, re.IGNORECASE):
        return 'hash' # SHA256
    
    return 'unknown'

# --- Interfaz de Usuario (UI) con Streamlit ---

st.set_page_config(page_title="AECCP-Lite Demo", layout="wide", initial_sidebar_state="collapsed")
st.title("🛡️ AECCP-Lite: Demo de Plataforma OSINT")
st.markdown(""" Esta demo implementa los conceptos del paper **AECCP (Automated Event Classification and Correlation Platform)**.Ingrese un Indicador de Compromiso (IoC) para aplicar los módulos:
* **Enricher (Enriquecedor):** Llama a APIs OSINT (VirusTotal, AbuseIPDB) para obtener contexto.
* **Classifier (Clasificador):** Asigna una categoría de la Taxonomía Unificada (UT) basada en los resultados.
* **Trimmer (Recortador):** Muestra solo las métricas clave en lugar de datos JSON crudos.
""")

st.divider()

# Input del usuario
ioc_input = st.text_input("Ingrese un IoC (IP, Dominio, o Hash de archivo):", placeholder="Ej: 8.8.8.8 o un hash SHA256")
analyze_button = st.button("Analizar IoC")

# Lógica de análisis
if analyze_button and ioc_input:
    
    ioc_type = detect_ioc_type(ioc_input)
    
    if ioc_type == 'unknown':
        st.error(f"Tipo de IoC no reconocido. Por favor ingrese una IP, Dominio, MD5, SHA1 o SHA256 válido.")
    else:
        st.header(f"Análisis para: `{ioc_input}` (Tipo: {ioc_type.upper()})")
        
        with st.spinner(f"Contactando fuentes OSINT..."):
            
            # --- Columnas para la UI ---
            col1, col2 = st.columns(2)

            # --- Lógica para IP ---
            if ioc_type == 'ip':
                # Módulo Enricher: AbuseIPDB
                with col1:
                    st.subheader("Informe de AbuseIPDB")
                    abuse_data = get_abuseipdb_report(ioc_input)
                    if abuse_data and 'data' in abuse_data:
                        data = abuse_data['data']
                        score = data['abuseConfidenceScore']
                        
                        # Módulo Trimmer
                        st.metric("Confianza de Abuso", f"{score}%")
                        st.metric("País", data.get('countryCode', 'N/A'))
                        st.metric("Reportes Totales", data.get('totalReports', 0))
                        
                        # Módulo Classifier (usando Taxonomía Unificada del paper)
                        st.subheader("Clasificación (UT)")
                        if score > 75:
                            st.error("**[unified:intrusion-attempts='brute-force/scanning']**")
                        elif score > 25:
                            st.warning("**[unified:information-gathering='scanning']**")
                        else:
                            st.success("**[Clasificado: Benigno]**")
                        
                        with st.expander("Ver datos crudos de AbuseIPDB"):
                            st.json(abuse_data)
                    else:
                        st.error("No se pudo obtener el reporte de AbuseIPDB.")

                # Módulo Enricher: VirusTotal (para IP)
                with col2:
                    st.subheader("Informe de VirusTotal")
                    vt_data = get_virustotal_report('ip', ioc_input)
                    if vt_data and 'data' in vt_data:
                        stats = vt_data['data']['attributes']['last_analysis_stats']
                        
                        total_vendors = (
                            stats.get('harmless', 0) + 
                            stats.get('malicious', 0) + 
                            stats.get('suspicious', 0) + 
                            stats.get('undetected', 0)
                        )

                        st.metric("Detecciones Maliciosas (VT)", f"{stats['malicious']}", 
                                help=f"De {total_vendors} vendedores totales.") 
                        
                        if stats['malicious'] > 5:
                            st.error("**[unified:abusive-content='spam/malicious-host']**")
                        elif stats['malicious'] > 0:
                            st.warning("**[unified:abusive-content='potentially-unwanted']**")
                        else:
                            st.success("**[Clasificado: Benigno]**")

                        with st.expander("Ver datos crudos de VirusTotal (IP)"):
                            st.json(vt_data)
                    else:
                        st.error("No se pudo obtener el reporte de VirusTotal.")

            # --- Lógica para Dominio o Hash ---
            else:
                # Módulo Enricher: VirusTotal (para Hash o Dominio)
                with col1:
                    st.subheader("Informe de VirusTotal")
                    vt_data = get_virustotal_report(ioc_type, ioc_input)
                    
                    if vt_data and 'data' in vt_data:
                        stats = vt_data['data']['attributes']['last_analysis_stats']
                        
                        # Módulo Trimmer
                        st.metric("Detecciones Maliciosas (VT)", f"{stats['malicious']}", 
                                  help=f"De {stats['total_vendors']} vendedores totales.")

                        # Módulo Classifier (simple)
                        st.subheader("Clasificación (UT)")
                        if stats['malicious'] > 10:
                            if ioc_type == 'hash':
                                st.error("**[unified:malicious-code='trojan/ransomware']**")
                            else:
                                st.error("**[unified:fraud='phishing/malicious-domain']**")
                        elif stats['malicious'] > 0:
                            st.warning("**[unified:malicious-code='potentially-unwanted']**")
                        else:
                            st.success("**[Clasificado: Benigno]**")

                        with st.expander("Ver datos crudos de VirusTotal"):
                            st.json(vt_data)
                    else:
                        st.error("No se pudo obtener el reporte de VirusTotal.")
                
                with col2:
                    st.info("El análisis de AbuseIPDB es solo para direcciones IP.")