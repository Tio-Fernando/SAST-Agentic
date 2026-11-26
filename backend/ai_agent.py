import os
from dotenv import load_dotenv
from crewai import Agent, Task, Crew, LLM

load_dotenv()

SELECTED_MODEL = "openrouter/google/gemini-2.5-flash" 

crew_llm = LLM(
    model=SELECTED_MODEL,
    api_key=os.getenv("OPENROUTER_API_KEY"),
    base_url="https://openrouter.ai/api/v1",
    temperature=0.1,
    max_tokens=4000
)

def analyze_code_with_ai(code_content):
    security_reviewer = Agent(
        role='Cyber Security Engineer & White-Box Penetration Tester',
        goal='Menganalisis source code untuk mencari kerentanan keamanan, terutama OWASP Top 10.',
        backstory='Kamu adalah seorang auditor keamanan aplikasi web yang sangat berpengalaman. Kamu ahli mengidentifikasi celah seperti SQL Injection, XSS, dan ketiadaan validasi, serta mahir merumuskan saran mitigasi beserta metrik skor CVSS v3.1.',
        verbose=True,
        allow_delegation=False,
        llm=crew_llm,
    )

    review_task = Task(
        description=f'''
        Tolong periksa kumpulan baris source code di bawah ini dengan sangat teliti untuk mencari berbagai kerentanan keamanan berdasarkan standar terbaru **OWASP Top 10 (2025)**:
        
        SOURCE CODE:
        {code_content}
        
        ARAHAN:
        Jika seluruh kode ini AMAN, tuliskan dengan jelas: "Status: NORMAL / AMAN".
        Jika ditemukan kerentanan (seperti Injection, Broken Access Control / IDOR, Cryptographic Failures, Security Misconfiguration, dll sesuai OWASP 2025), berikan laporan detail dengan format:
        1. Nama Kerentanan (berdasarkan OWASP Top 10 2025)
        2. File dan Baris yang Terdampak
        3. Penjelasan Analisis Masalah
        4. Skor Risiko CVSS v3.1
        5. Saran Perbaikan / Mitigasi (Sertakan contoh potongan kode perbaikannya)
        ''',
        expected_output="Laporan analisis keamanan komprehensif yang memuat daftar kerentanan OWASP Top 10 (2025), skor CVSS v3.1, dan rekomendasi perbaikan kode.",
        agent=security_reviewer
    )

    crew = Crew(
        agents=[security_reviewer],
        tasks=[review_task]
    )

    print("AI sedang menganalisis kode, mohon tunggu...")
    result = crew.kickoff()
    
    return str(result)

if __name__ == "__main__":
    dummy_vulnerable_code = """
    <?php
    $id = $_GET['id'];
    $conn = new mysqli("localhost", "root", "", "test_db");
    $result = $conn->query("SELECT * FROM users WHERE id = " . $id);
    while($row = $result->fetch_assoc()) {
        echo "Nama: " . $row['name'];
    }
    ?>
    """

    print("Mulai menguji AI Agent dengan kode dummy...")
    hasil_laporan = analyze_code_with_ai(dummy_vulnerable_code)
    print("\n--- HASIL ANALISIS AI ---")
    print(hasil_laporan)