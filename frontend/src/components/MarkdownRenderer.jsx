import React from 'react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import { Prism as SyntaxHighlighter } from 'react-syntax-highlighter';
import { vscDarkPlus } from 'react-syntax-highlighter/dist/esm/styles/prism';

const codeBlockStyle = {
    margin: 0,
    padding: '12px',
    backgroundColor: '#090d16',
    fontSize: '11.5px',
    lineHeight: '1.5',
};

const multilinePlainCodeStyle = {
    margin: '10px 0',
    padding: '12px',
    backgroundColor: '#090d16',
    fontSize: '11.5px',
    lineHeight: '1.5',
    borderRadius: '8px',
    border: '1px solid #065f46',
};

const markdownComponents = {
    h1: ({ children }) => <h1 className="sast-md-h1">{children}</h1>,
    h2: ({ children }) => <h2 className="sast-md-h2">{children}</h2>,
    h3: ({ children }) => <h3 className="sast-md-h3">{children}</h3>,
    p: ({ children }) => <p className="sast-md-p">{children}</p>,
    ul: ({ children }) => <ul className="sast-md-list">{children}</ul>,
    ol: ({ children }) => <ol className="sast-md-list">{children}</ol>,
    li: ({ children }) => <li className="sast-md-li">{children}</li>,
    blockquote: ({ children }) => <blockquote className="sast-md-blockquote">{children}</blockquote>,
    table: ({ children }) => (
        <div className="sast-md-table-wrap">
            <table className="sast-md-table">{children}</table>
        </div>
    ),
    th: ({ children }) => <th className="sast-md-th">{children}</th>,
    td: ({ children }) => <td className="sast-md-td">{children}</td>,
    code({ inline, className, children, ...props }) {
        const match = /language-(\w+)/.exec(className || '');
        const codeText = String(children).replace(/\n$/, '');

        if (!inline && match) {
            return (
                <div className="sast-md-code-block">
                    <div className="sast-md-code-lang">{match[1]}</div>
                    <SyntaxHighlighter
                        language={match[1]}
                        style={vscDarkPlus}
                        PreTag="div"
                        customStyle={codeBlockStyle}
                        {...props}
                    >
                        {codeText}
                    </SyntaxHighlighter>
                </div>
            );
        }

        if (!inline && codeText.includes('\n')) {
            return (
                <SyntaxHighlighter
                    language="text"
                    style={vscDarkPlus}
                    PreTag="div"
                    customStyle={multilinePlainCodeStyle}
                    {...props}
                >
                    {codeText}
                </SyntaxHighlighter>
            );
        }

        return (
            <code className="sast-md-inline-code" {...props}>
                {children}
            </code>
        );
    },
};

export default function MarkdownRenderer({ content }) {
    return (
        <ReactMarkdown components={markdownComponents} remarkPlugins={[remarkGfm]}>
            {content}
        </ReactMarkdown>
    );
}