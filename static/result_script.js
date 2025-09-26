// Update character count
function updateCharCount() {
    const text = document.getElementById("resultText").value;
    document.getElementById("charCount").textContent = text.length.toLocaleString();
}

// Copy result function with enhanced feedback
function copyResult() {
    const textArea = document.getElementById("resultText");
    const copyBtn = document.getElementById("copyBtn");
    
    navigator.clipboard.writeText(textArea.value).then(function() {
        // Success animation
        copyBtn.classList.add('copy-success');
        copyBtn.innerHTML = '<i class="fas fa-check me-2"></i>Copied!';
        
        // Reset button after 2 seconds
        setTimeout(() => {
        copyBtn.classList.remove('copy-success');
        copyBtn.innerHTML = '<i class="fas fa-copy me-2"></i>Copy to Clipboard';
        }, 2000);
    }).catch(function() {
        // Fallback for older browsers
        textArea.select();
        textArea.setSelectionRange(0, 99999);
        document.execCommand("copy");
        
        copyBtn.innerHTML = '<i class="fas fa-check me-2"></i>Copied!';
        setTimeout(() => {
        copyBtn.innerHTML = '<i class="fas fa-copy me-2"></i>Copy to Clipboard';
        }, 2000);
    });
}

// Initialize character count
updateCharCount();
