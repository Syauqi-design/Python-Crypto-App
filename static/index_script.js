function resetSubmitButton() {
    const submitBtn = document.getElementById('submitBtn');
    if (submitBtn) {
        submitBtn.classList.remove('loading');
        submitBtn.innerHTML = '<i class="fas fa-rocket me-2"></i>Execute Cipher';
        submitBtn.disabled = false;
    }
}

// Dynamic UI updates based on selections
document.getElementById('modeSelect').addEventListener('change', function() {
    const textSection = document.getElementById('textSection');
    const fileSection = document.getElementById('fileSection');
    
    if (this.value === 'file') {
        textSection.style.display = 'none';
        fileSection.style.display = 'block';
    } else {
        textSection.style.display = 'block';
        fileSection.style.display = 'none';
    }
});

// Update key help text based on cipher selection
document.getElementById('cipherSelect').addEventListener('change', function() {
    const keyHelp = document.getElementById('keyHelp');
    const keyInput = document.getElementById('keyInput');
    
    const helpTexts = {
        'shift': 'Enter a number (e.g., 3 for Caesar cipher)',
        'substitution': 'Enter 26-letter substitution alphabet',
        'affine': 'Enter two numbers separated by comma (e.g., 5,8)',
        'vigenere': 'Enter a keyword (e.g., SECRET)',
        'hill': 'Enter matrix elements for Hill cipher',
        'permutation': 'Enter permutation key'
    };
    
    const placeholders = {
        'shift': '3',
        'substitution': 'ZYXWVUTSRQPONMLKJIHGFEDCBA',
        'affine': '5,8',
        'vigenere': 'SECRET',
        'hill': '3,2,5,7',
        'permutation': '3,1,2,5,4'
    };
    
    keyHelp.textContent = helpTexts[this.value] || 'Enter appropriate key for selected cipher';
    keyInput.placeholder = placeholders[this.value] || 'Enter key...';
});

// Form submission with fetch (fix for file download)
document.getElementById('cipherForm').addEventListener('submit', async function(event) {
    event.preventDefault(); // cegah submit normal

    const submitBtn = document.getElementById('submitBtn');
    submitBtn.classList.add('loading');
    submitBtn.innerHTML = '<i class="fas fa-spinner fa-spin me-2"></i>Processing...';
    submitBtn.disabled = true;

    const formData = new FormData(this);

    try {
        const response = await fetch('/process', {
            method: 'POST',
            body: formData
        });

        if (formData.get('mode') === 'file') {
            // Mode FILE → hasil = binary file
            if (!response.ok) throw new Error("Download failed");

            const blob = await response.blob();
            const downloadUrl = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = downloadUrl;

            // Ambil nama file dari Content-Disposition header
            const disposition = response.headers.get("Content-Disposition");
            let filename = "download.bin";
            if (disposition && disposition.includes("filename=")) {
                filename = disposition.split("filename=")[1].replace(/['"]/g, "");
            }
            a.download = filename;

            document.body.appendChild(a);
            a.click();
            a.remove();
            window.URL.revokeObjectURL(downloadUrl);

            resetSubmitButton();
        } else {
            // Mode TEXT → render HTML hasil langsung
            const html = await response.text();
            document.open();
            document.write(html);
            document.close();
        }
    } catch (err) {
        alert("Error: " + err.message);
        resetSubmitButton();
    }
});

// Trigger placeholder help saat awal load
document.getElementById('cipherSelect').dispatchEvent(new Event('change'));
