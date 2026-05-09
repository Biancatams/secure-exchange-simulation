import { useState } from 'react';
import './App.css';
import {
  computePublicValue,
  computeSharedKey,
  buildAesKey,
  chunkMessage,
  encryptBlock,
  decryptBlock,
  removePadding
} from './utils/diffieHellman';
import StepSection from './components/StepSection';
import InfoRow from './components/InfoRow';

function App() {
  const [privateA, setPrivateA] = useState('');
  const [privateB, setPrivateB] = useState('');
  const [message, setMessage] = useState('');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');

  function runSimulation() {
    setError('');
    const a = parseInt(privateA);
    const b = parseInt(privateB);

    if (isNaN(a) || isNaN(b) || a < 1 || b < 1) {
      setError('Private keys must be positive numbers.');
      return;
    }
    if (!message.trim()) {
      setError('Please enter a message.');
      return;
    }

    const pubA = computePublicValue(a);
    const pubB = computePublicValue(b);
    const sharedKeyA = computeSharedKey(pubB, a);
    const sharedKeyB = computeSharedKey(pubA, b);
    const aesKey = buildAesKey(sharedKeyA);

    const chunks = chunkMessage(message);
    const encryptedChunks = chunks.map(chunk => encryptBlock(chunk, aesKey));
    const fullCiphertext = encryptedChunks.join('');

    const decryptedChunks = [];
    for (let i = 0; i < fullCiphertext.length; i += 16) {
      decryptedChunks.push(decryptBlock(fullCiphertext.slice(i, i + 16), aesKey));
    }
    const decryptedMessage = removePadding(decryptedChunks.join(''));

    setResult({ pubA, pubB, sharedKeyA, sharedKeyB, aesKey, chunks, encryptedChunks, decryptedChunks, decryptedMessage });
  }

  return (
    <div className="container">
      <h1 className="title">Secure Information Exchange Program Simulation</h1>

      <div className="input-area">
        <div className="input-row">
          <label>Private Key A:</label>
          <input
            type="number"
            value={privateA}
            onChange={e => setPrivateA(e.target.value)}
            placeholder="Enter decimal value"
          />
        </div>
        <div className="input-row">
          <label>Private Key B:</label>
          <input
            type="number"
            value={privateB}
            onChange={e => setPrivateB(e.target.value)}
            placeholder="Enter decimal value"
          />
        </div>
        <div className="input-row">
          <label>Message:</label>
          <input
            type="text"
            value={message}
            onChange={e => setMessage(e.target.value)}
            placeholder="Enter message"
          />
        </div>
        {error && <p className="error">{error}</p>}
        <button className="run-btn" onClick={runSimulation}>Run Simulation</button>
      </div>

      {result && (
        <>
          <StepSection title="Step 1 - Diffie-Hellman Key Exchange">
            <InfoRow label="Prime (p):" value="199" />
            <InfoRow label="Generator (g):" value="127" />
            <InfoRow label="Private Key A:" value={privateA} />
            <InfoRow label="Private Key B:" value={privateB} />
            <InfoRow label="Public Value A (g^a mod p):" value={result.pubA} />
            <InfoRow label="Public Value B (g^b mod p):" value={result.pubB} />
            <InfoRow label="Shared Key (computed by A):" value={result.sharedKeyA} />
            <InfoRow label="Shared Key (computed by B):" value={result.sharedKeyB} />
            <InfoRow label="Keys match:" value={result.sharedKeyA === result.sharedKeyB ? 'Yes' : 'No'} />
          </StepSection>

          <StepSection title="Step 2 - AES-128 Key Construction">
            <InfoRow label="Shared Key:" value={result.sharedKeyA} />
            <InfoRow label="Digit count:" value={String(result.sharedKeyA).length} />
            <InfoRow label="AES Key (16 chars):" value={result.aesKey} />
          </StepSection>

          <StepSection title="Step 3 - Message Chunking and Encryption">
            <InfoRow label="Message:" value={message} />
            <table className="block-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Plaintext Block</th>
                  <th>Encrypted (hex)</th>
                </tr>
              </thead>
              <tbody>
                {result.chunks.map((chunk, i) => (
                  <tr key={i}>
                    <td>{i + 1}</td>
                    <td>{chunk}</td>
                    <td>
                      {Array.from(result.encryptedChunks[i])
                        .map(c => c.charCodeAt(0).toString(16).padStart(2, '0'))
                        .join(' ')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </StepSection>

          <StepSection title="Step 4 - Decryption">
            <table className="block-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Decrypted Block</th>
                </tr>
              </thead>
              <tbody>
                {result.decryptedChunks.map((chunk, i) => (
                  <tr key={i}>
                    <td>{i + 1}</td>
                    <td>{chunk}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </StepSection>

          <StepSection title="Final Output">
            <div className="final-output">
              <strong>Decrypted Message:</strong> {result.decryptedMessage}
            </div>
          </StepSection>
        </>
      )}
    </div>
  );
}

export default App;