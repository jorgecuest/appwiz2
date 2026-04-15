import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

# --- CONFIG ---
st.set_page_config(page_title="Security Analytics 2026", layout="wide")

COLORS = {
    'Critical': '#b91c1c', 
    'High': '#ea580c',     
    'Medium': '#f59e0b',   
    'Low': '#10b981',      
    'Info': '#3b82f6',     
    'AWS': '#FF9900',
    'Azure': '#0089D6',
    'GCP': '#4285F4',
    'Other': '#64748b'
}
SEVERITY_ORDER = ['Critical', 'High', 'Medium', 'Low', 'Info']

# Custom CSS for aesthetics similar to original react app
st.markdown("""
<style>
    .stMetric {
        background-color: #ffffff;
        padding: 15px;
        border-radius: 10px;
        box-shadow: 0 1px 3px rgba(0,0,0,0.1);
        border: 1px solid #e2e8f0;
    }
    div[data-testid="stMetricValue"] {
        font-size: 24px;
        font-weight: bold;
    }
    div[data-testid="stMetricLabel"] {
        font-size: 14px;
        color: #64748b;
        font-weight: 600;
        text-transform: uppercase;
    }
</style>
""", unsafe_allow_html=True)

# --- DATA LOADING ---
@st.cache_data
def get_mock_data():
    return pd.DataFrame([
        {'Name': 'CVE-2017-10140', 'CVSSSeverity': 'High', 'HasExploit': 'TRUE', 'FindingStatus': 'Open', 'AssetType': 'VIRTUAL_MACHINE', 'CloudPlatform': 'AWS'},
        {'Name': 'CVE-2023-1234', 'CVSSSeverity': 'Critical', 'HasExploit': 'TRUE', 'FindingStatus': 'Open', 'AssetType': 'CONTAINER_IMAGE', 'CloudPlatform': 'AWS'},
        {'Name': 'CVE-2022-5678', 'CVSSSeverity': 'Critical', 'HasExploit': 'TRUE', 'FindingStatus': 'Open', 'AssetType': 'CONTAINER_IMAGE', 'CloudPlatform': 'AWS'},
        {'Name': 'CVE-2025-0001', 'CVSSSeverity': 'High', 'HasExploit': 'FALSE', 'FindingStatus': 'Open', 'AssetType': 'VIRTUAL_MACHINE', 'CloudPlatform': 'Azure'}
    ])

def process_data(df):
    df = df.copy()
    if 'Name' not in df.columns: df['Name'] = 'N/A'
    if 'CVSSSeverity' not in df.columns: df['CVSSSeverity'] = 'Info'
    if 'HasExploit' not in df.columns: df['HasExploit'] = 'FALSE'
    if 'FindingStatus' not in df.columns: df['FindingStatus'] = 'Unknown'
    if 'AssetType' not in df.columns: df['AssetType'] = 'Unknown'
    if 'CloudPlatform' not in df.columns: df['CloudPlatform'] = 'Other'
    
    df['Name'] = df['Name'].fillna('N/A')
    df['CVSSSeverity'] = df['CVSSSeverity'].fillna('Info')
    df['FindingStatus'] = df['FindingStatus'].fillna('Unknown')
    df['AssetType'] = df['AssetType'].fillna('Unknown')
    df['CloudPlatform'] = df['CloudPlatform'].fillna('Other')
    df['HasExploit'] = df['HasExploit'].astype(str).str.upper().apply(lambda x: 'TRUE' if x == 'TRUE' else 'FALSE')
    return df

st.title("🛡️ Security Analytics 2026")
st.markdown("Cargue su reporte (CSV/Excel) para analizar la infraestructura.")

# --- FILE UPLOAD ---
uploaded_file = st.file_uploader("Subir Reporte Central (CSV, XLSX)", type=["csv", "xlsx", "xls"])

if uploaded_file is not None:
    filename = uploaded_file.name.lower()
    try:
        if filename.endswith('.csv'):
            raw_data = pd.read_csv(uploaded_file)
        else:
            raw_data = pd.read_excel(uploaded_file)
        df = process_data(raw_data)
        st.success("Archivo procesado correctamente")
    except Exception as e:
        st.error(f"Error procesando el archivo: {e}")
        df = process_data(get_mock_data())
else:
    df = process_data(get_mock_data())
    st.info("Mostrando datos de ejemplo. Por favor suba un archivo para ver sus propios datos.")

st.markdown("---")

# --- STATS ---
total_findings = len(df)
exploitable = len(df[df['HasExploit'] == 'TRUE'])
critical = len(df[df['CVSSSeverity'] == 'Critical'])
open_status = len(df[df['FindingStatus'] == 'Open'])

col1, col2, col3, col4 = st.columns(4)
col1.metric("📄 Total Hallazgos", total_findings)
col2.metric("🛑 Críticas", critical)
col3.metric("⚠️ Explotables", exploitable)
col4.metric("🕒 Estado: Open", open_status)

st.write("")
st.write("")

row1_col1, row1_col2 = st.columns([1, 2])

# 1. Pirámide de Riesgos
with row1_col1:
    st.subheader("Riesgo Explotable (Alta Prioridad)")
    exploitable_df = df[df['HasExploit'] == 'TRUE']
    if not exploitable_df.empty:
        pyramid_data = exploitable_df['CVSSSeverity'].value_counts().reset_index()
        pyramid_data.columns = ['severity', 'count']
        
        # Make sure only existing severities are categorized
        present_severities = [s for s in SEVERITY_ORDER if s in pyramid_data['severity'].values]
        
        pyramid_data['severity'] = pd.Categorical(pyramid_data['severity'], categories=present_severities[::-1], ordered=True)
        pyramid_data = pyramid_data.sort_values('severity')
        
        fig1 = px.bar(pyramid_data, x="count", y="severity", orientation='h',
                      color="severity", color_discrete_map=COLORS)
        fig1.update_layout(showlegend=False, xaxis_title=None, yaxis_title=None, margin=dict(l=0, r=0, t=0, b=0), height=300)
        st.plotly_chart(fig1, use_container_width=True)
    else:
        st.write("No hay riesgos explotables.")

# 2. Asset Comparison
with row1_col2:
    st.subheader("Contenedores vs Máquinas Virtuales (Críticas/Altas)")
    filtered_df = df[(df['AssetType'].isin(['CONTAINER_IMAGE', 'VIRTUAL_MACHINE'])) & (df['CVSSSeverity'].isin(['Critical', 'High']))]
    if not filtered_df.empty:
        grouped = filtered_df.groupby(['AssetType', 'CVSSSeverity']).size().reset_index(name='count')
        grouped['AssetType'] = grouped['AssetType'].map({'CONTAINER_IMAGE': 'Contenedores', 'VIRTUAL_MACHINE': 'VMs'})
        fig2 = px.bar(grouped, x="AssetType", y="count", color="CVSSSeverity", 
                      barmode='stack', color_discrete_map=COLORS)
        fig2.update_layout(xaxis_title=None, yaxis_title=None, margin=dict(l=0, r=0, t=0, b=0), height=300)
        st.plotly_chart(fig2, use_container_width=True)
    else:
        st.write("No hay datos para esta vista.")

st.write("")

row2_col1, row2_col2, row2_col3 = st.columns(3)

# 3. Urgency Matrix
with row2_col1:
    st.subheader("Matriz Finding Status")
    if not df.empty:
        matrix_df = pd.crosstab(df['CVSSSeverity'], df['FindingStatus'])
        # Sort index by Severity Order
        existing_severities = [s for s in SEVERITY_ORDER if s in matrix_df.index]
        matrix_df = matrix_df.loc[existing_severities]
        st.dataframe(matrix_df, use_container_width=True)
    else:
        st.write("No hay datos.")

# 4. Top 10 CVEs
with row2_col2:
    st.subheader("Top 10 CVEs Recurrentes")
    if not df.empty:
        top_cves = df['Name'].value_counts().head(10).reset_index()
        top_cves.columns = ['Vulnerabilidad', 'Total']
        st.dataframe(top_cves, hide_index=True, use_container_width=True)
    else:
        st.write("No hay datos.")

# 5. Cloud Platform Distribution
with row2_col3:
    st.subheader("Exposición por Cloud")
    if not df.empty:
        cloud_counts = df['CloudPlatform'].value_counts().reset_index()
        cloud_counts.columns = ['CloudPlatform', 'Count']
        fig5 = px.pie(cloud_counts, values='Count', names='CloudPlatform', hole=0.4,
                      color='CloudPlatform', color_discrete_map=COLORS)
        fig5.update_layout(margin=dict(l=0, r=20, t=20, b=20), height=250)
        st.plotly_chart(fig5, use_container_width=True)
        
        # Info box
        total = len(df)
        aws_count = len(df[df['CloudPlatform'] == 'AWS'])
        if aws_count > 0:
            aws_percentage = round((aws_count / total) * 100)
            st.info(f"El **{aws_percentage}%** de los hallazgos se concentran en AWS. Se recomienda auditar las políticas de IAM globales.")
    else:
        st.write("No hay datos.")
